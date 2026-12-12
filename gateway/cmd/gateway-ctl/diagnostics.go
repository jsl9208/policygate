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
	NetworkMode string                `json:"network_mode"`
	ProxyEngine string                `json:"proxy_engine"`
	Sysctls     map[string]*int       `json:"sysctls"`
	PBRReturn   PBRDiagnostics        `json:"pbr_return"`
	Dataplane   DataplaneDiagnostics  `json:"dataplane"`
	DNSInbound  DNSInboundDiagnostics `json:"dns_inbound"`
	Platform    string                `json:"platform"`
}

type PBRDiagnostics struct {
	Status         string         `json:"status"`
	Summary        string         `json:"summary"`
	TablePresent   bool           `json:"table_present"`
	RulePresent    bool           `json:"rule_present"`
	PolicyIPRules  []string       `json:"policy_ip_rules"`
	TablePreview   []string       `json:"table_preview"`
	PacketCounters map[string]int `json:"packet_counters"`
}

type DataplaneDiagnostics struct {
	Status                string `json:"status"`
	Summary               string `json:"summary"`
	TProxyTablePresent    bool   `json:"tproxy_table_present"`
	TProxyRulePresent     bool   `json:"tproxy_rule_present"`
	TProxyPackets         int    `json:"tproxy_packets"`
	TunTablePresent       bool   `json:"tun_table_present"`
	TunRulePresent        bool   `json:"tun_rule_present"`
	TunIfaceUp            bool   `json:"tun_iface_up"`
	SendRedirectsDisabled *bool  `json:"send_redirects_disabled,omitempty"`
	HookInstalled         bool   `json:"hook_installed"`
}

type DNSInboundDiagnostics struct {
	Port      int  `json:"port"`
	Listening bool `json:"listening"`
}

type diagProbeSnapshot struct {
	IsLinux        bool
	Platform       string
	Sysctls        map[string]*int
	DNSPort        int
	DNSListening   bool
	HookInstalled  bool
	TunIfaceUp     bool
	NFTTablesRaw   string
	NFTErr         error
	IPRulesRaw     string
	IPErr          error
	PBRTableName   string
	PBRTableRaw    string
	TProxyTableRaw string
	TunTableRaw    string
}

var (
	counterPacketsRe = regexp.MustCompile(`packets\s+(\d+)`)
	tproxyRuleRe     = regexp.MustCompile(`(?i)(fwmark\s+0x0*1(/0x0*1)?|lookup\s+100\b)`)
	tunRuleRe        = regexp.MustCompile(`(?i)(fwmark\s+0x0*2(/0x0*2)?|lookup\s+101\b)`)
	pbrRuleRe        = regexp.MustCompile(`(?i)(fwmark\s+0x0*1000(/0x0*1000)?|lookup\s+90\b)`)
)

// CollectDiagnostics performs a strictly read-only inspection of sysctls, nftables, ip rules, TUN, and DNS port.
func CollectDiagnostics(ctx context.Context, cfg Config, overlay ConfigOverlaySummary, hook *DataplaneHook) DiagnosticsResponse {
	sysctls := map[string]*int{
		"ip_forward":             readSysctlInt("/proc/sys/net/ipv4/ip_forward"),
		"rp_filter_all":          readSysctlInt("/proc/sys/net/ipv4/conf/all/rp_filter"),
		"rp_filter_default":      readSysctlInt("/proc/sys/net/ipv4/conf/default/rp_filter"),
		"send_redirects_all":     readSysctlInt("/proc/sys/net/ipv4/conf/all/send_redirects"),
		"send_redirects_default": readSysctlInt("/proc/sys/net/ipv4/conf/default/send_redirects"),
	}
	if cfg.LANIface != "" {
		sysctls["rp_filter_lan"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", cfg.LANIface))
		sysctls["send_redirects_lan"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/send_redirects", cfg.LANIface))
	}
	if cfg.TransitIface != "" {
		sysctls["rp_filter_transit"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", cfg.TransitIface))
		sysctls["send_redirects_transit"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/send_redirects", cfg.TransitIface))
	}

	dnsPort := 1053
	if overlay.DNSPort != nil && *overlay.DNSPort > 0 {
		dnsPort = *overlay.DNSPort
	}

	snap := diagProbeSnapshot{
		IsLinux:       runtime.GOOS == "linux",
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		Sysctls:       sysctls,
		DNSPort:       dnsPort,
		DNSListening:  probeLocalPortListening(dnsPort),
		HookInstalled: hook != nil && hook.Available(),
		TunIfaceUp:    probeTunInterfaceUp(cfg.TunIface),
	}

	if snap.IsLinux {
		snap.NFTTablesRaw, snap.NFTErr = runReadOnlyCmd(ctx, "nft", "list", "tables")
		snap.IPRulesRaw, snap.IPErr = runReadOnlyCmd(ctx, "ip", "rule", "show")
		if snap.NFTErr == nil {
			if strings.Contains(snap.NFTTablesRaw, "policygate_tproxy") {
				snap.TProxyTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "policygate_tproxy")
			}
			if strings.Contains(snap.NFTTablesRaw, "policygate_tun") {
				snap.TunTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "policygate_tun")
			}
			switch {
			case strings.Contains(snap.NFTTablesRaw, "policygate_pbr"):
				snap.PBRTableName = "policygate_pbr"
				snap.PBRTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "policygate_pbr")
			case strings.Contains(snap.NFTTablesRaw, "pbr_return"):
				snap.PBRTableName = "pbr_return"
				snap.PBRTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "pbr_return")
			}
		}
	}

	return evaluateDiagnostics(cfg, snap)
}

func evaluateDiagnostics(cfg Config, snap diagProbeSnapshot) DiagnosticsResponse {
	sendRedirDisabled := evalSendRedirectsDisabled(snap.Sysctls)

	resp := DiagnosticsResponse{
		NetworkMode: cfg.NetworkMode,
		ProxyEngine: cfg.ProxyEngine,
		Sysctls:     snap.Sysctls,
		Platform:    snap.Platform,
		DNSInbound: DNSInboundDiagnostics{
			Port:      snap.DNSPort,
			Listening: snap.DNSListening,
		},
		Dataplane: DataplaneDiagnostics{
			Status:                "skipped",
			Summary:               "dataplane probe skipped",
			HookInstalled:         snap.HookInstalled,
			TunIfaceUp:            snap.TunIfaceUp,
			SendRedirectsDisabled: sendRedirDisabled,
		},
		PBRReturn: PBRDiagnostics{
			Status:         "skipped",
			Summary:        "network mode does not require pbr_return",
			PolicyIPRules:  []string{},
			TablePreview:   []string{},
			PacketCounters: map[string]int{},
		},
	}

	if !snap.IsLinux {
		resp.PBRReturn.Summary = fmt.Sprintf("read-only Linux nftables/ip-rule probe unavailable on %s", snap.Platform)
		resp.Dataplane.Summary = resp.PBRReturn.Summary
		return resp
	}

	policyRules := extractPolicyIPRules(snap.IPRulesRaw)
	hasTProxyRule := anyRuleMatches(policyRules, tproxyRuleRe)
	hasTunRule := anyRuleMatches(policyRules, tunRuleRe)
	hasPBRRule := anyRuleMatches(policyRules, pbrRuleRe)

	if cfg.NetworkMode == "none" {
		resp.Dataplane.Status = "skipped"
		resp.Dataplane.Summary = "network_mode=none skips dataplane rules"
		resp.PBRReturn.Status = "skipped"
		resp.PBRReturn.Summary = "network_mode=none skips pbr_return probe"
		resp.PBRReturn.PolicyIPRules = policyRules
		return resp
	}

	// Evaluate dataplane (tproxy / tun)
	if cfg.ProxyEngine == "tun" {
		tunTablePresent := snap.NFTErr == nil && strings.Contains(snap.NFTTablesRaw, "policygate_tun")
		resp.Dataplane.TunTablePresent = tunTablePresent
		resp.Dataplane.TunRulePresent = hasTunRule
		switch {
		case !snap.TunIfaceUp:
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = fmt.Sprintf("TUN interface (%s) is not up", cfg.TunIface)
		case !tunTablePresent || !hasTunRule:
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = "TUN interface is up, but policygate_tun table or policy routing rule (table 101) is missing"
		case cfg.NetworkMode == "side_router" && sendRedirDisabled != nil && !*sendRedirDisabled:
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = "TUN dataplane active, but send_redirects is not disabled (risk of ICMP Redirect loops)"
		default:
			resp.Dataplane.Status = "ok"
			resp.Dataplane.Summary = fmt.Sprintf("TUN dataplane (%s) and policy routing rule (table 101) active", cfg.TunIface)
		}
	} else {
		if snap.NFTErr != nil && snap.IPErr != nil {
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = fmt.Sprintf("nft/ip probe unavailable: %v", snap.NFTErr)
		} else {
			tproxyPresent := snap.NFTErr == nil && strings.Contains(snap.NFTTablesRaw, "policygate_tproxy")
			resp.Dataplane.TProxyTablePresent = tproxyPresent
			resp.Dataplane.TProxyRulePresent = hasTProxyRule
			if tproxyPresent && snap.TProxyTableRaw != "" {
				resp.Dataplane.TProxyPackets = sumCounterPackets(snap.TProxyTableRaw)
			}
			switch {
			case tproxyPresent && hasTProxyRule && cfg.NetworkMode == "side_router" && sendRedirDisabled != nil && !*sendRedirDisabled:
				resp.Dataplane.Status = "warn"
				resp.Dataplane.Summary = "TProxy table/rule active, but send_redirects is not 0 in side_router mode"
			case tproxyPresent && hasTProxyRule:
				resp.Dataplane.Status = "ok"
				if cfg.NetworkMode == "side_router" {
					resp.Dataplane.Summary = "TProxy table (policygate_tproxy), ip rule (table 100), and send_redirects=0 active"
				} else {
					resp.Dataplane.Summary = "TProxy table (policygate_tproxy) and ip rule (table 100) active"
				}
			case !snap.HookInstalled:
				resp.Dataplane.Status = "skipped"
				resp.Dataplane.Summary = "dataplane hook script not installed"
			default:
				resp.Dataplane.Status = "warn"
				resp.Dataplane.Summary = fmt.Sprintf(
					"TProxy dataplane incomplete (table_present=%t, rule_present=%t)",
					tproxyPresent,
					hasTProxyRule,
				)
			}
		}
	}

	// Evaluate PBR return
	if cfg.NetworkMode == "side_router" {
		resp.PBRReturn.Status = "skipped"
		resp.PBRReturn.Summary = "side_router mode does not use symmetric pbr_return (table 90); transparent proxy runs directly on LAN interface"
		resp.PBRReturn.PolicyIPRules = policyRules
		return resp
	}

	if snap.NFTErr != nil && snap.IPErr != nil {
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = fmt.Sprintf("nft/ip probe unavailable in current environment: %v", snap.NFTErr)
		return resp
	}

	resp.PBRReturn.PolicyIPRules = policyRules
	resp.PBRReturn.RulePresent = hasPBRRule

	if snap.PBRTableName != "" {
		resp.PBRReturn.TablePresent = true
		preview, counters := parsePBRTableOutput(snap.PBRTableRaw)
		resp.PBRReturn.TablePreview = preview
		resp.PBRReturn.PacketCounters = counters
	}

	switch {
	case resp.PBRReturn.TablePresent && hasPBRRule:
		resp.PBRReturn.Status = "ok"
		resp.PBRReturn.Summary = fmt.Sprintf("detected nftables %s table and symmetric PBR routing rule (table 90)", snap.PBRTableName)
	case resp.PBRReturn.TablePresent:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = fmt.Sprintf("detected nftables %s table, but symmetric PBR ip rule (0x1000 / table 90) not found", snap.PBRTableName)
	case hasPBRRule:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = "detected symmetric PBR ip rule (table 90), but policygate_pbr nftables table not found"
	default:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = "policygate_pbr table and symmetric PBR routing rules (table 90) not detected"
	}

	return resp
}

func evalSendRedirectsDisabled(sysctls map[string]*int) *bool {
	allVal, hasAll := sysctls["send_redirects_all"]
	lanVal, hasLan := sysctls["send_redirects_lan"]
	if (!hasAll || allVal == nil) && (!hasLan || lanVal == nil) {
		return nil
	}
	ok := true
	if hasAll && allVal != nil && *allVal != 0 {
		ok = false
	}
	if hasLan && lanVal != nil && *lanVal != 0 {
		ok = false
	}
	return &ok
}

func extractPolicyIPRules(ipRulesRaw string) []string {
	var policyRules []string
	for _, ln := range strings.Split(ipRulesRaw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		lower := strings.ToLower(ln)
		if (strings.Contains(lower, "fwmark") || strings.Contains(lower, "lookup") || strings.Contains(lower, "from ")) &&
			!strings.Contains(lower, "lookup main") &&
			!strings.Contains(lower, "lookup local") &&
			!strings.Contains(lower, "lookup default") {
			policyRules = append(policyRules, ln)
		}
	}
	if policyRules == nil {
		return []string{}
	}
	return policyRules
}

func anyRuleMatches(rules []string, re *regexp.Regexp) bool {
	for _, r := range rules {
		if re.MatchString(r) {
			return true
		}
	}
	return false
}

func parsePBRTableOutput(out string) ([]string, map[string]int) {
	preview := []string{}
	counters := map[string]int{
		"prerouting_orig": 0,
		"dstnat_dns53":    0,
		"output_reply":    0,
	}
	for _, ln := range strings.Split(out, "\n") {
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
	return preview, counters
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

func probeTunInterfaceUp(expectedIface string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	want := strings.ToLower(strings.TrimSpace(expectedIface))
	for _, iface := range ifaces {
		lower := strings.ToLower(iface.Name)
		if want != "" && lower == want && iface.Flags&net.FlagUp != 0 {
			return true
		}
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
	// Check TCP listener first (sing-box direct inbound listens on TCP & UDP).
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
	// Fallback: inspect Linux /proc/net/{udp,udp6,tcp,tcp6} for UDP-only or non-loopback listeners.
	if runtime.GOOS == "linux" {
		hexPort := fmt.Sprintf(":%04X", port)
		for _, procFile := range []string{"/proc/net/udp", "/proc/net/udp6", "/proc/net/tcp", "/proc/net/tcp6"} {
			if procNetHasLocalPort(procFile, hexPort) {
				return true
			}
		}
	}
	return false
}

func procNetHasLocalPort(procPath, hexPortSuffix string) bool {
	raw, err := os.ReadFile(procPath)
	if err != nil {
		return false
	}
	lines := strings.Split(string(raw), "\n")
	for i := 1; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) < 4 {
			continue
		}
		if strings.HasSuffix(strings.ToUpper(fields[1]), hexPortSuffix) {
			return true
		}
	}
	return false
}
