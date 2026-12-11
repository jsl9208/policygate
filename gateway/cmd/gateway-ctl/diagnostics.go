package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type DiagnosticsResponse struct {
	NetworkMode string                 `json:"network_mode"`
	ProxyEngine string                 `json:"proxy_engine"`
	Sysctls     map[string]*int        `json:"sysctls"`
	PBRReturn   PBRDiagnostics         `json:"pbr_return"`
	Dataplane   DataplaneDiagnostics   `json:"dataplane"`
	DNSInbound  DNSInboundDiagnostics  `json:"dns_inbound"`
	Platform    string                 `json:"platform"`
}

type PBRDiagnostics struct {
	Status         string         `json:"status"`
	Summary        string         `json:"summary"`
	TablePresent   bool           `json:"table_present"`
	PolicyIPRules  []string       `json:"policy_ip_rules"`
	TablePreview   []string       `json:"table_preview"`
	PacketCounters map[string]int `json:"packet_counters"`
}

type DataplaneDiagnostics struct {
	Status             string `json:"status"`
	TProxyTablePresent bool   `json:"tproxy_table_present"`
	TProxyRulePresent  bool   `json:"tproxy_rule_present"`
	TProxyPackets      int    `json:"tproxy_packets"`
	TunIfaceUp         bool   `json:"tun_iface_up"`
	HookInstalled      bool   `json:"hook_installed"`
}

type DNSInboundDiagnostics struct {
	Port      int  `json:"port"`
	Listening bool `json:"listening"`
}

var counterPacketsRe = regexp.MustCompile(`packets\s+(\d+)`)

// CollectDiagnostics performs a strictly read-only inspection of sysctls, nftables, ip rules, and DNS port.
func CollectDiagnostics(ctx context.Context, cfg Config, overlay ConfigOverlaySummary, hook *DataplaneHook) DiagnosticsResponse {
	sysctls := map[string]*int{
		"ip_forward":         readSysctlInt("/proc/sys/net/ipv4/ip_forward"),
		"rp_filter_all":      readSysctlInt("/proc/sys/net/ipv4/conf/all/rp_filter"),
		"send_redirects_all": readSysctlInt("/proc/sys/net/ipv4/conf/all/send_redirects"),
	}

	dnsPort := 1053
	if overlay.DNSPort != nil && *overlay.DNSPort > 0 {
		dnsPort = *overlay.DNSPort
	}

	resp := DiagnosticsResponse{
		NetworkMode: cfg.NetworkMode,
		ProxyEngine: cfg.ProxyEngine,
		Sysctls:     sysctls,
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		DNSInbound: DNSInboundDiagnostics{
			Port:      dnsPort,
			Listening: probeLocalPortListening(dnsPort),
		},
		Dataplane: DataplaneDiagnostics{
			Status:        "skipped",
			HookInstalled: hook != nil && hook.Available(),
			TunIfaceUp:    probeTunInterfaceUp(),
		},
		PBRReturn: PBRDiagnostics{
			Status:         "skipped",
			Summary:        "network mode does not require pbr_return",
			PolicyIPRules:  []string{},
			TablePreview:   []string{},
			PacketCounters: map[string]int{},
		},
	}

	if runtime.GOOS != "linux" {
		resp.PBRReturn.Summary = fmt.Sprintf("read-only Linux nftables/ip-rule probe unavailable on %s", runtime.GOOS)
		return resp
	}

	tables, nftErr := runReadOnlyCmd(ctx, "nft", "list", "tables")
	ipRulesRaw, ipErr := runReadOnlyCmd(ctx, "ip", "rule", "show")

	var ipRules []string
	var policyRules []string
	if ipErr == nil {
		for _, ln := range strings.Split(ipRulesRaw, "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" {
				continue
			}
			ipRules = append(ipRules, ln)
			lower := strings.ToLower(ln)
			if (strings.Contains(lower, "fwmark") || strings.Contains(lower, "lookup") || strings.Contains(lower, "from ")) &&
				!strings.Contains(lower, "lookup main") &&
				!strings.Contains(lower, "lookup local") &&
				!strings.Contains(lower, "lookup default") {
				policyRules = append(policyRules, ln)
			}
		}
	}

	// Dataplane (tproxy / tun) probe
	if cfg.ProxyEngine == "tun" {
		if resp.Dataplane.TunIfaceUp {
			resp.Dataplane.Status = "ok"
		} else {
			resp.Dataplane.Status = "warn"
		}
	} else if nftErr == nil {
		tproxyPresent := strings.Contains(tables, "policygate_tproxy")
		resp.Dataplane.TProxyTablePresent = tproxyPresent
		for _, r := range policyRules {
			if strings.Contains(r, "0x1") || strings.Contains(r, "0x0001") || strings.Contains(r, "lookup 100") {
				resp.Dataplane.TProxyRulePresent = true
				break
			}
		}
		if tproxyPresent {
			if tpOut, err := runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "policygate_tproxy"); err == nil {
				resp.Dataplane.TProxyPackets = sumCounterPackets(tpOut)
			}
		}
		if tproxyPresent && resp.Dataplane.TProxyRulePresent {
			resp.Dataplane.Status = "ok"
		} else if cfg.NetworkMode == "none" || !resp.Dataplane.HookInstalled {
			resp.Dataplane.Status = "skipped"
		} else {
			resp.Dataplane.Status = "warn"
		}
	}

	// PBR return probe
	if cfg.NetworkMode == "side_router" || cfg.NetworkMode == "none" {
		resp.PBRReturn.Status = "skipped"
		resp.PBRReturn.Summary = fmt.Sprintf("network_mode=%s skips pbr_return probe", cfg.NetworkMode)
		resp.PBRReturn.PolicyIPRules = policyRules
		return resp
	}

	if nftErr != nil && ipErr != nil {
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = fmt.Sprintf("nft/ip probe unavailable in current environment: %v", nftErr)
		return resp
	}

	pbrTableName := ""
	switch {
	case strings.Contains(tables, "policygate_pbr"):
		pbrTableName = "policygate_pbr"
	case strings.Contains(tables, "pbr_return"):
		pbrTableName = "pbr_return"
	}

	var preview []string
	counters := map[string]int{}
	if pbrTableName != "" {
		resp.PBRReturn.TablePresent = true
		if out, err := runReadOnlyCmd(ctx, "nft", "list", "table", "inet", pbrTableName); err == nil {
			lines := strings.Split(out, "\n")
			for _, ln := range lines {
				trimmed := strings.TrimSpace(ln)
				if trimmed == "" {
					continue
				}
				if len(preview) < 16 {
					preview = append(preview, strings.TrimRight(ln, " \t"))
				}
				if strings.Contains(trimmed, "ct direction original") {
					counters["prerouting_orig"] += firstCounterPackets(trimmed)
				} else if strings.Contains(trimmed, "dport 53") || strings.Contains(trimmed, "dnat") {
					counters["dstnat_dns53"] += firstCounterPackets(trimmed)
				} else if strings.Contains(trimmed, "ct direction reply") {
					counters["output_reply"] += firstCounterPackets(trimmed)
				}
			}
		}
	}

	resp.PBRReturn.PolicyIPRules = policyRules
	resp.PBRReturn.TablePreview = preview
	resp.PBRReturn.PacketCounters = counters

	switch {
	case resp.PBRReturn.TablePresent && len(policyRules) > 0:
		resp.PBRReturn.Status = "ok"
		resp.PBRReturn.Summary = fmt.Sprintf("detected nftables %s table and %d policy routing rule(s)", pbrTableName, len(policyRules))
	case resp.PBRReturn.TablePresent:
		resp.PBRReturn.Status = "ok"
		resp.PBRReturn.Summary = fmt.Sprintf("detected nftables %s table", pbrTableName)
	case len(policyRules) > 0:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = fmt.Sprintf("detected %d policy routing rule(s), but pbr table not found", len(policyRules))
	default:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = "pbr table and policy routing rules not detected"
	}

	return resp
}

func readSysctlInt(path string) *int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil
	}
	return &v
}

func runReadOnlyCmd(ctx context.Context, name string, args ...string) (string, error) {
	if _, err := exec.LookPath(name); err != nil {
		return "", err
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, name, args...).CombinedOutput()
	return string(out), err
}

func firstCounterPackets(line string) int {
	m := counterPacketsRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return 0
	}
	v, _ := strconv.Atoi(m[1])
	return v
}

func sumCounterPackets(output string) int {
	total := 0
	for _, m := range counterPacketsRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 {
			v, _ := strconv.Atoi(m[1])
			total += v
		}
	}
	return total
}

func probeTunInterfaceUp() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		lower := strings.ToLower(iface.Name)
		if strings.HasPrefix(lower, "tun") && iface.Flags&net.FlagUp != 0 {
			return true
		}
	}
	return false
}

func probeLocalPortListening(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	// Check TCP listener first (direct inbound listens on TCP & UDP).
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return true
	}
	conn6, err := net.DialTimeout("tcp", fmt.Sprintf("[::1]:%d", port), 150*time.Millisecond)
	if err == nil {
		_ = conn6.Close()
		return true
	}
	return false
}
