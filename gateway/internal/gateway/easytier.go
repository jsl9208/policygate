package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultEasyTierDevName   = "et0"
	defaultEasyTierRPCPort   = 15888
	defaultEasyTierHostname  = "policygate-gateway"
	defaultEasyTierStability = 350 * time.Millisecond
)

var (
	etHostnameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$`)
	etDevNameRe  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)
)

// EasyTierApplySpec is the validated control payload accepted by POST /v1/easytier/apply.
type EasyTierApplySpec struct {
	Enabled        bool     `json:"enabled"`
	NetworkName    string   `json:"network_name"`
	NetworkSecret  string   `json:"network_secret,omitempty"`
	Hostname       string   `json:"hostname"`
	DHCP           bool     `json:"dhcp"`
	IPv4           string   `json:"ipv4"`
	Peers          []string `json:"peers"`
	ProxyNetworks  []string `json:"proxy_networks"`
	DevName        string   `json:"dev_name"`
	Listeners      []string `json:"listeners"`
	EnableExitNode bool     `json:"enable_exit_node"`
	DisableP2P     bool     `json:"disable_p2p"`
	LatencyFirst   bool     `json:"latency_first"`
	UseSmoltcp     bool     `json:"use_smoltcp"`
	MultiThread    bool     `json:"multi_thread"`
	RPCPort        int      `json:"rpc_port"`
}

// EasyTierPeerSummary summarizes one remote EasyTier peer reported by easytier-cli.
type EasyTierPeerSummary struct {
	Hostname    string `json:"hostname"`
	IPv4        string `json:"ipv4"`
	Cost        string `json:"cost"`
	LatencyMs   string `json:"latency_ms"`
	LossRate    string `json:"loss_rate"`
	TunnelProto string `json:"tunnel_proto"`
	NATType     string `json:"nat_type"`
	Version     string `json:"version"`
}

// EasyTierStatusSnapshot describes binary detection, TUN readiness, process health, and optional peer data.
type EasyTierStatusSnapshot struct {
	OK            bool                  `json:"ok"`
	Installed     bool                  `json:"installed"`
	BinaryPath    string                `json:"binary_path"`
	Version       string                `json:"version"`
	CLIInstalled  bool                  `json:"cli_installed"`
	CLIPath       string                `json:"cli_path"`
	TunAvailable  bool                  `json:"tun_available"`
	Enabled       bool                  `json:"enabled"`
	Running       bool                  `json:"running"`
	PID           int                   `json:"pid"`
	UptimeSec     int64                 `json:"uptime_sec"`
	Restarts      int                   `json:"restarts"`
	NetworkName   string                `json:"network_name"`
	Hostname      string                `json:"hostname"`
	DevName       string                `json:"dev_name"`
	RPCPort       int                   `json:"rpc_port"`
	VirtualIP     string                `json:"virtual_ip"`
	Peers         []EasyTierPeerSummary `json:"peers"`
	PeerCount     int                   `json:"peer_count"`
	LastError     string                `json:"last_error"`
	LastErrorCode string                `json:"last_error_code"`
	UpdatedAt     string                `json:"updated_at"`
}

type easyTierPersistedMeta struct {
	Enabled     bool   `json:"enabled"`
	NetworkName string `json:"network_name"`
	Hostname    string `json:"hostname"`
	DevName     string `json:"dev_name"`
	RPCPort     int    `json:"rpc_port"`
	UpdatedAt   string `json:"updated_at"`
}

type EasyTierError struct {
	Status int
	Code   string
	Msg    string
}

func (e *EasyTierError) Error() string {
	return e.Msg
}

// EasyTierManager supervises an optional easytier-core child process independently of sing-box.
type EasyTierManager struct {
	cfg           Config
	logs          *LogBuffer
	lifecycle     context.Context
	cancel        context.CancelFunc
	tunProbeFn    func() bool
	stabilityWait time.Duration

	applyMu      sync.Mutex
	generation   uint64
	restartTimer *time.Timer

	mu                 sync.Mutex
	cmd                *exec.Cmd
	doneCh             chan struct{}
	outputDone         chan struct{}
	pid                int
	running            bool
	startedAt          time.Time
	restarts           int
	consecutiveCrashes int
	shuttingDown       bool

	enabled       bool
	networkName   string
	activeSecret  string
	hostname      string
	devName       string
	rpcPort       int
	updatedAt     string
	lastError     string
	lastErrorCode string
	lastStderr    string
}

func NewEasyTierManager(cfg Config, logs *LogBuffer) *EasyTierManager {
	life, cancel := context.WithCancel(context.Background())
	return &EasyTierManager{
		cfg:           cfg,
		logs:          logs,
		lifecycle:     life,
		cancel:        cancel,
		tunProbeFn:    probeTunDevice,
		stabilityWait: defaultEasyTierStability,
		hostname:      defaultEasyTierHostname,
		devName:       defaultEasyTierDevName,
		rpcPort:       defaultEasyTierRPCPort,
	}
}

func ValidateEasyTierSpec(spec *EasyTierApplySpec) error {
	if spec == nil {
		return errors.New("easytier payload is required")
	}
	spec.NetworkName = strings.TrimSpace(spec.NetworkName)
	spec.Hostname = strings.TrimSpace(spec.Hostname)
	if spec.Hostname == "" {
		spec.Hostname = defaultEasyTierHostname
	}
	spec.DevName = strings.TrimSpace(spec.DevName)
	if spec.DevName == "" {
		spec.DevName = defaultEasyTierDevName
	}
	if spec.RPCPort == 0 {
		spec.RPCPort = defaultEasyTierRPCPort
	}
	spec.IPv4 = strings.TrimSpace(spec.IPv4)
	if spec.Peers == nil {
		spec.Peers = []string{}
	}
	if spec.ProxyNetworks == nil {
		spec.ProxyNetworks = []string{}
	}
	if spec.Listeners == nil {
		spec.Listeners = []string{}
	}

	if !etHostnameRe.MatchString(spec.Hostname) {
		return errors.New("hostname must contain only ASCII letters, digits, and hyphens (max 63 chars)")
	}
	if !etDevNameRe.MatchString(spec.DevName) {
		return errors.New("dev_name must start with a letter and contain at most 15 characters (letters, digits, _, -)")
	}
	if spec.RPCPort < 1024 || spec.RPCPort > 65535 {
		return errors.New("rpc_port must be between 1024 and 65535")
	}
	if hasControlOrWhitespace(spec.NetworkName) || len(spec.NetworkName) > 64 {
		return errors.New("network_name must not contain whitespace or control characters (max 64 chars)")
	}
	if spec.Enabled && spec.NetworkName == "" {
		return errors.New("network_name is required when EasyTier is enabled")
	}
	if spec.NetworkSecret != "" {
		if utf8.RuneCountInString(spec.NetworkSecret) < 4 || len(spec.NetworkSecret) > 256 || hasControlChars(spec.NetworkSecret) {
			return errors.New("network_secret must be 4-256 characters and contain no control characters")
		}
	}

	if spec.DHCP {
		spec.IPv4 = ""
	} else if spec.IPv4 == "" {
		if spec.Enabled {
			return errors.New("ipv4 is required when dhcp is disabled")
		}
	} else {
		normalized, err := normalizeEasyTierIPv4(spec.IPv4)
		if err != nil {
			return err
		}
		spec.IPv4 = normalized
	}

	if len(spec.Peers) > 32 {
		return errors.New("at most 32 peer URIs are supported")
	}
	cleanedPeers := make([]string, 0, len(spec.Peers))
	for _, raw := range spec.Peers {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if err := validateEasyTierURI(trimmed, "peer"); err != nil {
			return err
		}
		cleanedPeers = append(cleanedPeers, trimmed)
	}
	spec.Peers = cleanedPeers

	if len(spec.ProxyNetworks) > 64 {
		return errors.New("at most 64 proxy networks are supported")
	}
	cleanedCIDRs := make([]string, 0, len(spec.ProxyNetworks))
	for _, raw := range spec.ProxyNetworks {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return fmt.Errorf("invalid proxy_network CIDR %q (default routes must use enable_exit_node)", trimmed)
		}
		cleanedCIDRs = append(cleanedCIDRs, prefix.Masked().String())
	}
	spec.ProxyNetworks = cleanedCIDRs

	if len(spec.Listeners) > 16 {
		return errors.New("at most 16 listeners are supported")
	}
	cleanedListeners := make([]string, 0, len(spec.Listeners))
	for _, raw := range spec.Listeners {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if err := validateEasyTierURI(trimmed, "listener"); err != nil {
			return err
		}
		cleanedListeners = append(cleanedListeners, trimmed)
	}
	spec.Listeners = cleanedListeners
	return nil
}

func normalizeEasyTierIPv4(raw string) (string, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Addr().IsUnspecified() || p.Bits() == 0 || p.Bits() > 32 {
			return "", fmt.Errorf("invalid virtual IPv4 CIDR %q", raw)
		}
		return p.String(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() || addr.IsUnspecified() {
		return "", fmt.Errorf("invalid virtual IPv4 address %q", raw)
	}
	return addr.String() + "/24", nil
}

func validateEasyTierURI(raw, label string) error {
	if len(raw) > 256 || hasControlOrWhitespace(raw) {
		return fmt.Errorf("invalid %s URI %q", label, raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid %s URI %q", label, raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "tcp", "udp", "wg", "ws", "wss", "quic":
	default:
		return fmt.Errorf("unsupported %s scheme %q (expected tcp, udp, wg, ws, wss, or quic)", label, u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return fmt.Errorf("%s URI %q must not contain credentials, query, or fragment", label, raw)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return fmt.Errorf("%s URI %q must include host and port", label, raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%s URI %q has an invalid port", label, raw)
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func tomlString(s string) string {
	return strconv.Quote(s)
}

func renderEasyTierTOML(spec EasyTierApplySpec) string {
	var b strings.Builder
	b.WriteString("instance_name = \"policygate\"\n")
	b.WriteString("hostname = " + tomlString(spec.Hostname) + "\n")
	if spec.DHCP {
		b.WriteString("dhcp = true\n")
	} else {
		b.WriteString("dhcp = false\n")
		if spec.IPv4 != "" {
			b.WriteString("ipv4 = " + tomlString(spec.IPv4) + "\n")
		}
	}
	if len(spec.Listeners) == 0 {
		b.WriteString("listeners = []\n")
	} else {
		quoted := make([]string, len(spec.Listeners))
		for i, l := range spec.Listeners {
			quoted[i] = tomlString(l)
		}
		b.WriteString("listeners = [" + strings.Join(quoted, ", ") + "]\n")
	}
	b.WriteString("rpc_portal = " + tomlString(fmt.Sprintf("127.0.0.1:%d", spec.RPCPort)) + "\n")

	b.WriteString("\n[network_identity]\n")
	b.WriteString("network_name = " + tomlString(spec.NetworkName) + "\n")
	b.WriteString("network_secret = " + tomlString(spec.NetworkSecret) + "\n")

	for _, peer := range spec.Peers {
		b.WriteString("\n[[peer]]\n")
		b.WriteString("uri = " + tomlString(peer) + "\n")
	}
	for _, cidr := range spec.ProxyNetworks {
		b.WriteString("\n[[proxy_network]]\n")
		b.WriteString("cidr = " + tomlString(cidr) + "\n")
	}

	b.WriteString("\n[flags]\n")
	b.WriteString("dev_name = " + tomlString(spec.DevName) + "\n")
	b.WriteString(fmt.Sprintf("enable_exit_node = %t\n", spec.EnableExitNode))
	b.WriteString(fmt.Sprintf("disable_p2p = %t\n", spec.DisableP2P))
	b.WriteString(fmt.Sprintf("latency_first = %t\n", spec.LatencyFirst))
	b.WriteString(fmt.Sprintf("use_smoltcp = %t\n", spec.UseSmoltcp))
	b.WriteString(fmt.Sprintf("multi_thread = %t\n", spec.MultiThread))
	return b.String()
}

func extractSecretFromTOML(raw []byte) string {
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "network_secret") {
			continue
		}
		_, rhs, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val, err := strconv.Unquote(strings.TrimSpace(rhs))
		if err == nil {
			return val
		}
	}
	return ""
}

func isExecutableFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return false
	}
	return st.Mode()&0o111 != 0
}

func resolveEasyTierBin(configured string) string {
	if configured = strings.TrimSpace(configured); configured != "" {
		if isExecutableFile(configured) {
			return configured
		}
		return ""
	}
	if isExecutableFile("/usr/local/bin/easytier-core") {
		return "/usr/local/bin/easytier-core"
	}
	if found, err := exec.LookPath("easytier-core"); err == nil && isExecutableFile(found) {
		return found
	}
	return ""
}

func resolveEasyTierCLIBin(configured, corePath string) string {
	if configured = strings.TrimSpace(configured); configured != "" {
		if isExecutableFile(configured) {
			return configured
		}
		return ""
	}
	if corePath != "" {
		sibling := filepath.Join(filepath.Dir(corePath), "easytier-cli")
		if isExecutableFile(sibling) {
			return sibling
		}
	}
	if isExecutableFile("/usr/local/bin/easytier-cli") {
		return "/usr/local/bin/easytier-cli"
	}
	if found, err := exec.LookPath("easytier-cli"); err == nil && isExecutableFile(found) {
		return found
	}
	return ""
}

func probeEasyTierVersion(ctx context.Context, binPath string) string {
	if binPath == "" {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, binPath, "--version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if len(line) > 120 {
		line = line[:120]
	}
	return line
}

func probeTunDevice() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// Initialize restores persisted metadata and secret redaction state before startup.
func (m *EasyTierManager) Initialize() {
	metaPath := m.cfg.EasyTierMetaPath()
	if metaPath != "" {
		if raw, err := os.ReadFile(metaPath); err == nil {
			var meta easyTierPersistedMeta
			if json.Unmarshal(raw, &meta) == nil {
				m.mu.Lock()
				m.enabled = meta.Enabled
				m.networkName = meta.NetworkName
				if meta.Hostname != "" {
					m.hostname = meta.Hostname
				}
				if meta.DevName != "" {
					m.devName = meta.DevName
				}
				if meta.RPCPort >= 1024 && meta.RPCPort <= 65535 {
					m.rpcPort = meta.RPCPort
				}
				m.updatedAt = meta.UpdatedAt
				m.mu.Unlock()
			}
		}
	}
	if cfgPath := m.cfg.EasyTierConfigPath(); cfgPath != "" {
		if raw, err := os.ReadFile(cfgPath); err == nil {
			if sec := extractSecretFromTOML(raw); sec != "" {
				m.mu.Lock()
				m.activeSecret = sec
				m.mu.Unlock()
				m.logs.SetNamedSecrets("easytier", sec)
			}
		}
	}
}

// StartIfEnabled launches easytier-core on gateway boot if it was previously enabled.
// Startup errors are recorded without blocking sing-box or gateway-ctl startup.
func (m *EasyTierManager) StartIfEnabled() {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if m.lifecycle.Err() != nil {
		return
	}
	m.mu.Lock()
	enabled := m.enabled
	shuttingDown := m.shuttingDown
	running := m.running
	m.mu.Unlock()
	if !enabled || shuttingDown || running {
		return
	}

	cfgPath := m.cfg.EasyTierConfigPath()
	if cfgPath == "" {
		return
	}
	if _, err := os.Stat(cfgPath); err != nil {
		m.setError("ET_CONFIG_MISSING", "EasyTier config file is missing on gateway")
		m.logs.Append("agent", "warn", "easytier enabled in metadata but config file missing; skipping auto-start")
		return
	}
	binPath := resolveEasyTierBin(m.cfg.EasyTierBin)
	if binPath == "" {
		m.setError("ET_BINARY_MISSING", "easytier-core binary not found on gateway")
		m.logs.Append("agent", "warn", "easytier enabled but easytier-core binary not found; skipping auto-start")
		return
	}
	if !m.tunProbeFn() {
		m.setError("ET_TUN_UNAVAILABLE", "/dev/net/tun is not available in gateway container")
		m.logs.Append("agent", "warn", "easytier enabled but /dev/net/tun is unavailable; skipping auto-start")
		return
	}
	if _, err := m.spawnLocked(binPath, cfgPath); err != nil {
		msg := m.logs.Redact(err.Error())
		m.setError("ET_START_FAILED", msg)
		m.logs.Append("agent", "warn", fmt.Sprintf("easytier auto-start failed: %s", msg))
	}
}

// Apply persists the EasyTier configuration and starts/restarts or stops easytier-core.
func (m *EasyTierManager) Apply(ctx context.Context, spec EasyTierApplySpec) (EasyTierStatusSnapshot, error) {
	if err := ValidateEasyTierSpec(&spec); err != nil {
		return EasyTierStatusSnapshot{}, &EasyTierError{Status: 400, Code: "ET_INVALID_CONFIG", Msg: err.Error()}
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if m.lifecycle.Err() != nil {
		return EasyTierStatusSnapshot{}, &EasyTierError{Status: 503, Code: "ET_SHUTTING_DOWN", Msg: "gateway is shutting down"}
	}

	if !spec.Enabled {
		if err := m.stopLocked(m.cfg.StopGraceTimeout, true, spec); err != nil {
			return EasyTierStatusSnapshot{}, err
		}
		return m.statusUnlocked(ctx, false), nil
	}

	binPath := resolveEasyTierBin(m.cfg.EasyTierBin)
	if binPath == "" {
		m.setError("ET_BINARY_MISSING", "easytier-core binary not found on gateway")
		return EasyTierStatusSnapshot{}, &EasyTierError{
			Status: 409,
			Code:   "ET_BINARY_MISSING",
			Msg:    "未检测到 easytier-core 二进制，请先挂载到网关容器 /usr/local/bin/easytier-core",
		}
	}
	if !m.tunProbeFn() {
		m.setError("ET_TUN_UNAVAILABLE", "/dev/net/tun is not available in gateway container")
		return EasyTierStatusSnapshot{}, &EasyTierError{
			Status: 409,
			Code:   "ET_TUN_UNAVAILABLE",
			Msg:    "网关容器缺少 /dev/net/tun 设备，请在 compose 中映射 /dev/net/tun:/dev/net/tun",
		}
	}

	cfgPath := m.cfg.EasyTierConfigPath()
	metaPath := m.cfg.EasyTierMetaPath()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o750); err != nil {
		return EasyTierStatusSnapshot{}, &EasyTierError{Status: 500, Code: "ET_WRITE_FAILED", Msg: fmt.Sprintf("create easytier dir: %v", err)}
	}

	prevTOML, prevTOMLErr := os.ReadFile(cfgPath)
	hadPrevTOML := prevTOMLErr == nil
	m.mu.Lock()
	prevSecret := m.activeSecret
	m.mu.Unlock()
	if prevSecret == "" && hadPrevTOML {
		prevSecret = extractSecretFromTOML(prevTOML)
	}

	// Keep both the previous and new secrets registered until the old child stops and drains.
	m.logs.SetNamedSecrets("easytier", prevSecret, spec.NetworkSecret)
	tomlData := []byte(renderEasyTierTOML(spec))
	if err := atomicWriteFile(cfgPath, tomlData, 0o600); err != nil {
		m.logs.SetNamedSecrets("easytier", prevSecret)
		return EasyTierStatusSnapshot{}, &EasyTierError{Status: 500, Code: "ET_WRITE_FAILED", Msg: fmt.Sprintf("write easytier config: %v", err)}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	meta := easyTierPersistedMeta{
		Enabled:     true,
		NetworkName: spec.NetworkName,
		Hostname:    spec.Hostname,
		DevName:     spec.DevName,
		RPCPort:     spec.RPCPort,
		UpdatedAt:   now,
	}
	metaBytes, _ := json.MarshalIndent(meta, "", "  ")
	if err := atomicWriteFile(metaPath, metaBytes, 0o600); err != nil {
		if hadPrevTOML {
			_ = atomicWriteFile(cfgPath, prevTOML, 0o600)
		} else {
			_ = os.Remove(cfgPath)
		}
		m.logs.SetNamedSecrets("easytier", prevSecret)
		return EasyTierStatusSnapshot{}, &EasyTierError{Status: 500, Code: "ET_WRITE_FAILED", Msg: fmt.Sprintf("write easytier meta: %v", err)}
	}

	m.stopProcessLocked(m.cfg.StopGraceTimeout)
	m.logs.SetNamedSecrets("easytier", spec.NetworkSecret)

	m.mu.Lock()
	m.enabled = true
	m.networkName = spec.NetworkName
	m.activeSecret = spec.NetworkSecret
	m.hostname = spec.Hostname
	m.devName = spec.DevName
	m.rpcPort = spec.RPCPort
	m.updatedAt = now
	m.consecutiveCrashes = 0
	m.lastError = ""
	m.lastErrorCode = ""
	m.lastStderr = ""
	m.mu.Unlock()

	doneCh, err := m.spawnLocked(binPath, cfgPath)
	if err != nil {
		msg := m.logs.Redact(err.Error())
		m.setError("ET_START_FAILED", msg)
		return EasyTierStatusSnapshot{}, &EasyTierError{Status: 503, Code: "ET_START_FAILED", Msg: msg}
	}

	if m.stabilityWait > 0 {
		timer := time.NewTimer(m.stabilityWait)
		defer timer.Stop()
		select {
		case <-doneCh:
			m.mu.Lock()
			m.cancelRestartLocked()
			detail := m.lastStderr
			if detail == "" {
				detail = m.lastError
			}
			m.mu.Unlock()
			if detail == "" {
				detail = "easytier-core exited immediately during startup"
			}
			detail = m.logs.Redact(detail)
			m.setError("ET_START_FAILED", detail)
			return EasyTierStatusSnapshot{}, &EasyTierError{Status: 503, Code: "ET_START_FAILED", Msg: detail}
		case <-ctx.Done():
			return EasyTierStatusSnapshot{}, &EasyTierError{Status: 503, Code: "ET_START_FAILED", Msg: ctx.Err().Error()}
		case <-timer.C:
		}
	}

	return m.statusUnlocked(ctx, true), nil
}

// Stop disables EasyTier, stops any running process, and removes the secret-bearing TOML file.
func (m *EasyTierManager) Stop(ctx context.Context) (EasyTierStatusSnapshot, error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if err := m.stopLocked(m.cfg.StopGraceTimeout, true, EasyTierApplySpec{
		Hostname: m.currentHostname(),
		DevName:  m.currentDevName(),
		RPCPort:  m.currentRPCPort(),
	}); err != nil {
		return EasyTierStatusSnapshot{}, err
	}
	return m.statusUnlocked(ctx, false), nil
}

// BeginShutdown cancels EasyTier lifecycle and prevents any further auto-starts or applies.
func (m *EasyTierManager) BeginShutdown() {
	m.cancel()
	m.mu.Lock()
	m.shuttingDown = true
	m.cancelRestartLocked()
	m.mu.Unlock()
}

// Shutdown gracefully terminates easytier-core on gateway exit while keeping persisted config intact.
func (m *EasyTierManager) Shutdown(ctx context.Context) {
	m.BeginShutdown()

	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	grace := m.cfg.StopGraceTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < grace {
			grace = rem
		}
	}
	m.stopProcessLocked(grace)
}

func (m *EasyTierManager) stopLocked(grace time.Duration, removeConfig bool, spec EasyTierApplySpec) error {
	m.mu.Lock()
	m.enabled = false
	m.cancelRestartLocked()
	m.mu.Unlock()

	m.stopProcessLocked(grace)

	if removeConfig {
		if cfgPath := m.cfg.EasyTierConfigPath(); cfgPath != "" {
			if err := os.Remove(cfgPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				msg := m.logs.Redact(fmt.Sprintf("remove easytier config: %v", err))
				m.setError("ET_CLEANUP_FAILED", msg)
				return &EasyTierError{Status: 500, Code: "ET_CLEANUP_FAILED", Msg: msg}
			}
		}
		m.logs.SetNamedSecrets("easytier")
		now := time.Now().UTC().Format(time.RFC3339)
		if metaPath := m.cfg.EasyTierMetaPath(); metaPath != "" {
			meta := easyTierPersistedMeta{
				Enabled:     false,
				NetworkName: spec.NetworkName,
				Hostname:    spec.Hostname,
				DevName:     spec.DevName,
				RPCPort:     spec.RPCPort,
				UpdatedAt:   now,
			}
			if raw, err := json.MarshalIndent(meta, "", "  "); err == nil {
				_ = os.MkdirAll(filepath.Dir(metaPath), 0o750)
				_ = atomicWriteFile(metaPath, raw, 0o600)
			}
		}
		m.mu.Lock()
		m.activeSecret = ""
		m.updatedAt = now
		m.lastError = ""
		m.lastErrorCode = ""
		m.mu.Unlock()
	} else {
		m.logs.SetNamedSecrets("easytier")
		m.mu.Lock()
		m.activeSecret = ""
		m.mu.Unlock()
	}
	return nil
}

func (m *EasyTierManager) spawnLocked(binPath, cfgPath string) (chan struct{}, error) {
	cmd := exec.Command(binPath, "-c", cfgPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("easytier stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("easytier stderr pipe: %w", err)
	}

	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, ErrShuttingDown
	}
	m.cancelRestartLocked()
	m.generation++
	generation := m.generation
	if err := cmd.Start(); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("start easytier-core: %w", err)
	}
	doneCh := make(chan struct{})
	outputDone := make(chan struct{})
	pid := cmd.Process.Pid
	m.cmd = cmd
	m.doneCh = doneCh
	m.outputDone = outputDone
	m.pid = pid
	m.running = true
	m.startedAt = time.Now()
	m.lastError = ""
	m.lastErrorCode = ""
	m.mu.Unlock()

	m.logs.Append("agent", "info", fmt.Sprintf("started easytier-core (pid=%d, config=%s)", pid, cfgPath))
	var outputWg sync.WaitGroup
	outputWg.Add(2)
	go func() { defer outputWg.Done(); m.streamOutput(stdout, "info", false) }()
	go func() { defer outputWg.Done(); m.streamOutput(stderr, "warn", true) }()
	go func() { outputWg.Wait(); close(outputDone) }()
	go m.watchChild(cmd, doneCh, pid, generation)
	return doneCh, nil
}

func (m *EasyTierManager) streamOutput(r io.Reader, level string, captureErr bool) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		redacted := m.logs.Redact(line)
		m.logs.Append("easytier", level, redacted)
		if captureErr {
			m.mu.Lock()
			if len(redacted) > 240 {
				m.lastStderr = redacted[:240]
			} else {
				m.lastStderr = redacted
			}
			m.mu.Unlock()
		}
	}
}

func (m *EasyTierManager) watchChild(cmd *exec.Cmd, doneCh chan struct{}, pid int, generation uint64) {
	waitErr := cmd.Wait()
	m.mu.Lock()
	if m.generation == generation && m.cmd == cmd {
		m.running = false
		m.pid = 0
		if time.Since(m.startedAt) > 15*time.Second {
			m.consecutiveCrashes = 0
		}
		if waitErr != nil && !m.shuttingDown && m.enabled {
			m.lastErrorCode = "ET_EXITED"
			m.lastError = m.logs.Redact(waitErr.Error())
		}
		m.scheduleRestartLocked()
	}
	close(doneCh)
	m.mu.Unlock()

	if waitErr != nil {
		m.logs.Append("agent", "error", fmt.Sprintf("easytier-core (pid=%d) exited with error: %v", pid, waitErr))
	} else {
		m.logs.Append("agent", "info", fmt.Sprintf("easytier-core (pid=%d) exited cleanly", pid))
	}
}

func (m *EasyTierManager) cancelRestartLocked() {
	if m.restartTimer != nil {
		m.restartTimer.Stop()
		m.restartTimer = nil
		m.generation++
	}
}

func (m *EasyTierManager) scheduleRestartLocked() {
	if m.shuttingDown || !m.enabled || m.running || m.restartTimer != nil {
		return
	}
	m.restarts++
	backoff := min(30*time.Second, time.Second<<min(m.consecutiveCrashes, 5))
	m.consecutiveCrashes++
	generation := m.generation
	m.logs.Append("agent", "warn", fmt.Sprintf("scheduling easytier-core restart in %s", backoff))
	m.restartTimer = time.AfterFunc(backoff, func() { m.restartGeneration(generation) })
}

func (m *EasyTierManager) restartGeneration(generation uint64) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	if m.shuttingDown || !m.enabled || m.running || m.generation != generation || m.restartTimer == nil {
		m.mu.Unlock()
		return
	}
	m.cancelRestartLocked()
	m.mu.Unlock()

	binPath := resolveEasyTierBin(m.cfg.EasyTierBin)
	cfgPath := m.cfg.EasyTierConfigPath()
	if binPath == "" {
		m.setError("ET_BINARY_MISSING", "easytier-core binary not found on gateway")
		return
	}
	if !m.tunProbeFn() {
		m.setError("ET_TUN_UNAVAILABLE", "/dev/net/tun is not available in gateway container")
		return
	}
	if _, err := m.spawnLocked(binPath, cfgPath); err != nil {
		msg := m.logs.Redact(err.Error())
		m.setError("ET_START_FAILED", msg)
		m.logs.Append("agent", "error", fmt.Sprintf("failed to restart easytier-core: %s", msg))
	}
}

func (m *EasyTierManager) stopProcessLocked(grace time.Duration) {
	if grace <= 0 {
		grace = defaultStopGraceTimeout
	}
	m.mu.Lock()
	cmd := m.cmd
	doneCh := m.doneCh
	outputDone := m.outputDone
	running := m.running
	pid := m.pid
	m.cancelRestartLocked()
	m.mu.Unlock()

	if !running || cmd == nil || cmd.Process == nil {
		return
	}

	m.logs.Append("agent", "info", fmt.Sprintf("sending SIGTERM to easytier-core (pid=%d)", pid))
	_ = cmd.Process.Signal(syscall.SIGTERM)

	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-doneCh:
	case <-timer.C:
		m.logs.Append("agent", "warn", fmt.Sprintf("easytier-core (pid=%d) did not exit within %s; sending SIGKILL", pid, grace))
		_ = cmd.Process.Kill()
		<-doneCh
	}
	if outputDone != nil {
		drainTimer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-outputDone:
			drainTimer.Stop()
		case <-drainTimer.C:
		}
	}
}

func (m *EasyTierManager) setError(code, msg string) {
	m.mu.Lock()
	m.lastErrorCode = code
	m.lastError = msg
	m.mu.Unlock()
}

func (m *EasyTierManager) currentHostname() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hostname == "" {
		return defaultEasyTierHostname
	}
	return m.hostname
}

func (m *EasyTierManager) currentDevName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.devName == "" {
		return defaultEasyTierDevName
	}
	return m.devName
}

func (m *EasyTierManager) currentRPCPort() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rpcPort < 1024 || m.rpcPort > 65535 {
		return defaultEasyTierRPCPort
	}
	return m.rpcPort
}

// Status probes binary/TUN availability and returns runtime state (plus optional CLI peer info).
func (m *EasyTierManager) Status(ctx context.Context, queryPeers bool) EasyTierStatusSnapshot {
	return m.statusUnlocked(ctx, queryPeers)
}

func (m *EasyTierManager) statusUnlocked(ctx context.Context, queryPeers bool) EasyTierStatusSnapshot {
	binPath := resolveEasyTierBin(m.cfg.EasyTierBin)
	cliPath := resolveEasyTierCLIBin(m.cfg.EasyTierCLIBin, binPath)
	version := probeEasyTierVersion(ctx, binPath)
	tunAvail := m.tunProbeFn()

	m.mu.Lock()
	snap := EasyTierStatusSnapshot{
		OK:            true,
		Installed:     binPath != "",
		BinaryPath:    binPath,
		Version:       version,
		CLIInstalled:  cliPath != "",
		CLIPath:       cliPath,
		TunAvailable:  tunAvail,
		Enabled:       m.enabled,
		Running:       m.running,
		PID:           m.pid,
		Restarts:      m.restarts,
		NetworkName:   m.networkName,
		Hostname:      m.hostname,
		DevName:       m.devName,
		RPCPort:       m.rpcPort,
		Peers:         []EasyTierPeerSummary{},
		LastError:     m.lastError,
		LastErrorCode: m.lastErrorCode,
		UpdatedAt:     m.updatedAt,
	}
	if m.running && !m.startedAt.IsZero() {
		snap.UptimeSec = int64(time.Since(m.startedAt).Seconds())
	}
	rpcPort := m.rpcPort
	running := m.running
	m.mu.Unlock()

	if running && queryPeers && cliPath != "" && rpcPort >= 1024 && rpcPort <= 65535 {
		vip, peers := queryEasyTierCLI(ctx, cliPath, rpcPort)
		snap.VirtualIP = vip
		if peers != nil {
			snap.Peers = peers
			snap.PeerCount = len(peers)
		}
	}
	return snap
}

func queryEasyTierCLI(ctx context.Context, cliPath string, rpcPort int) (string, []EasyTierPeerSummary) {
	portal := fmt.Sprintf("127.0.0.1:%d", rpcPort)
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var virtualIP string
	peers := []EasyTierPeerSummary{}

	if out, err := exec.CommandContext(cctx, cliPath, "-p", portal, "-o", "json", "peer").Output(); err == nil {
		virtualIP, peers = parseEasyTierCLIPeers(out)
	}
	if virtualIP == "" {
		nctx, ncancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer ncancel()
		if out, err := exec.CommandContext(nctx, cliPath, "-p", portal, "-o", "json", "node").Output(); err == nil {
			virtualIP = parseEasyTierCLINodeIP(out)
		}
	}
	return virtualIP, peers
}

func parseEasyTierCLIPeers(raw []byte) (string, []EasyTierPeerSummary) {
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return "", []EasyTierPeerSummary{}
	}
	var virtualIP string
	peers := make([]EasyTierPeerSummary, 0, len(rows))
	for _, row := range rows {
		cost := strings.TrimSpace(anyString(row["cost"]))
		ip := strings.TrimSpace(anyString(row["ipv4"]))
		if strings.EqualFold(cost, "local") {
			if ip != "" && virtualIP == "" {
				virtualIP = ip
			}
			continue
		}
		peers = append(peers, EasyTierPeerSummary{
			Hostname:    strings.TrimSpace(anyString(row["hostname"])),
			IPv4:        ip,
			Cost:        cost,
			LatencyMs:   strings.TrimSpace(anyString(row["lat_ms"])),
			LossRate:    strings.TrimSpace(anyString(row["loss_rate"])),
			TunnelProto: strings.TrimSpace(anyString(row["tunnel_proto"])),
			NATType:     strings.TrimSpace(anyString(row["nat_type"])),
			Version:     strings.TrimSpace(anyString(row["version"])),
		})
	}
	return virtualIP, peers
}

func parseEasyTierCLINodeIP(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil {
			for _, key := range []string{"ipv4_addr", "virtual_ipv4", "ipv4"} {
				if v := strings.TrimSpace(anyString(doc[key])); v != "" {
					return v
				}
			}
		}
		return ""
	}
	if strings.HasPrefix(trimmed, "[") {
		var kv []map[string]any
		if json.Unmarshal(raw, &kv) == nil {
			for _, item := range kv {
				k := strings.ToLower(strings.TrimSpace(anyString(item["key"])))
				if k == "virtual ip" || k == "ipv4" || k == "ipv4_addr" {
					if v := strings.TrimSpace(anyString(item["value"])); v != "" {
						return v
					}
				}
			}
		}
	}
	return ""
}

func anyString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case json.Number:
		return x.String()
	default:
		return ""
	}
}
