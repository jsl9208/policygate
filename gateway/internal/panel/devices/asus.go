package devices

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/api"
)

const (
	ASUSAuthModeKey      = sshAuthModeKey
	ASUSAuthModePassword = sshAuthModePassword

	ASUSKeySourcePasted  = sshKeySourcePasted
	ASUSKeySourceManaged = sshKeySourceManaged
	ASUSKeySourcePath    = sshKeySourcePath

	DefaultASUSPort = 22
	DefaultASUSUser = "admin"

	asusMarkBegin      = "__PG_ASUS_BEGIN__"
	asusMarkLeases     = "__PG_ASUS_LEASES__"
	asusMarkLeaseFile  = "__PG_ASUS_LEASE_FILE__:"
	asusMarkARP        = "__PG_ASUS_ARP__"
	asusMarkClientList = "__PG_ASUS_CLIENTLIST__"
	asusMarkWiredList  = "__PG_ASUS_WIREDLIST__"
	asusMarkAllWList   = "__PG_ASUS_ALLWLIST__"
	asusMarkNMP        = "__PG_ASUS_NMP__"
	asusMarkNVRAM      = "__PG_ASUS_NVRAM__"
	asusMarkKV         = "__PG_ASUS_KV__:"
	asusMarkPresent    = "__PG_ASUS_PRESENT__"
	asusMarkEnd        = "__PG_ASUS_END__"
)

// asusCollectCmd 为编译期只读采集常量，严禁拼接任何用户输入。
const asusCollectCmd = "printf '__PG_ASUS_BEGIN__\\n__PG_ASUS_LEASES__\\n'\n" +
	"p=0\n" +
	"if [ -r /var/lib/misc/dnsmasq.leases ]; then\n" +
	"  [ \"$p\" = 0 ] && printf '__PG_ASUS_PRESENT__\\n' && p=1\n" +
	"  printf '__PG_ASUS_LEASE_FILE__:/var/lib/misc/dnsmasq.leases\\n'\n" +
	"  cat /var/lib/misc/dnsmasq.leases 2>/dev/null || true; printf '\\n'\n" +
	"elif [ -r /tmp/var/lib/misc/dnsmasq.leases ]; then\n" +
	"  [ \"$p\" = 0 ] && printf '__PG_ASUS_PRESENT__\\n' && p=1\n" +
	"  printf '__PG_ASUS_LEASE_FILE__:/tmp/var/lib/misc/dnsmasq.leases\\n'\n" +
	"  cat /tmp/var/lib/misc/dnsmasq.leases 2>/dev/null || true; printf '\\n'\n" +
	"fi\n" +
	"for f in /var/lib/misc/dnsmasq-*.leases; do\n" +
	"  if [ -r \"$f\" ]; then\n" +
	"    [ \"$p\" = 0 ] && printf '__PG_ASUS_PRESENT__\\n' && p=1\n" +
	"    printf '__PG_ASUS_LEASE_FILE__:%s\\n' \"$f\"\n" +
	"    cat \"$f\" 2>/dev/null || true; printf '\\n'\n" +
	"  fi\n" +
	"done\n" +
	"printf '__PG_ASUS_ARP__\\n'\n" +
	"if [ -r /proc/net/arp ]; then printf '__PG_ASUS_PRESENT__\\n'; cat /proc/net/arp 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_ASUS_CLIENTLIST__\\n'\n" +
	"if [ -r /tmp/clientlist.json ]; then printf '__PG_ASUS_PRESENT__\\n'; cat /tmp/clientlist.json 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_ASUS_WIREDLIST__\\n'\n" +
	"if [ -r /tmp/wiredclientlist.json ]; then printf '__PG_ASUS_PRESENT__\\n'; cat /tmp/wiredclientlist.json 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_ASUS_ALLWLIST__\\n'\n" +
	"if [ -r /tmp/allwclientlist.json ]; then printf '__PG_ASUS_PRESENT__\\n'; cat /tmp/allwclientlist.json 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_ASUS_NMP__\\n'\n" +
	"if [ -r /jffs/nmp_cl_json.js ]; then printf '__PG_ASUS_PRESENT__\\n'; cat /jffs/nmp_cl_json.js 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_ASUS_NVRAM__\\n'\n" +
	"nvram_bin=\"\"\n" +
	"for p in /bin/nvram /sbin/nvram /usr/bin/nvram /usr/sbin/nvram; do\n" +
	"  if [ -x \"$p\" ]; then nvram_bin=\"$p\"; break; fi\n" +
	"done\n" +
	"if [ -z \"$nvram_bin\" ] && which nvram >/dev/null 2>&1; then nvram_bin=nvram; fi\n" +
	"if [ -n \"$nvram_bin\" ]; then\n" +
	"  printf '__PG_ASUS_PRESENT__\\n'\n" +
	"  for k in model lan_ipaddr lan_hwaddr custom_clientlist dhcp_staticlist sdn_rl wl0_ssid wl1_ssid wl2_ssid wl0.1_ssid wl1.1_ssid wl2.1_ssid; do\n" +
	"    printf '__PG_ASUS_KV__:%s\\n' \"$k\"\n" +
	"    \"$nvram_bin\" get \"$k\" 2>/dev/null || true\n" +
	"    printf '\\n'\n" +
	"  done\n" +
	"fi\n" +
	"printf '__PG_ASUS_END__\\n'"

var (
	errASUSDisallowedTarget = errors.New("不允许将华硕路由器 SSH 目标设置为受限地址")
	errASUSHostKeyUntrusted = errors.New("华硕路由器 SSH 主机指纹尚未登记信任")
	errASUSOutputLimit      = errors.New("华硕路由器 SSH 采集输出超过 4 MiB 上限")

	asusLeaseSDNFileRE = regexp.MustCompile(`^dnsmasq-(\d+)\.leases$`)
	asusWordTrimRE     = regexp.MustCompile(`[.,;:()/_-]+`)

	asusSpec = sshTargetSpec{
		label:             "华硕路由器",
		defaultPort:       DefaultASUSPort,
		defaultUser:       DefaultASUSUser,
		envPrefix:         "ASUS",
		reservedKeyFile:   "asus_id",
		knownHostsFile:    "asus_known_hosts",
		retestButtonLabel: "测试华硕路由器",
		keyAuthHint:       "华硕路由器 SSH 私钥认证失败，请确认公钥已写入路由器「系统管理 → 系统设置 → Authorized Keys」",
		disallowedTarget:  errASUSDisallowedTarget,
		hostKeyUntrusted:  errASUSHostKeyUntrusted,
		outputLimit:       errASUSOutputLimit,
	}
)

// NormalizeASUSAuthMode 归一化华硕路由器 SSH 认证模式，仅接受 key / password。
func NormalizeASUSAuthMode(raw string) string {
	return normalizeSSHAuthMode(raw)
}

// NormalizeASUSKeySource 归一化 SSH 私钥来源，仅接受 pasted / managed / path。
func NormalizeASUSKeySource(raw string) string {
	return normalizeSSHKeySource(raw)
}

// ASUS 封装华硕路由器（ASUSWRT / Merlin / KoolShare / AiMesh）纯 Go SSH 只读设备同步配置。
type ASUS struct {
	Host           string
	Port           int
	Username       string
	AuthMode       string
	KeySource      string
	KeyPath        string
	PrivateKey     string `json:"-"`
	Password       string `json:"-"`
	SecretsDir     string `json:"-"`
	KnownHostsPath string `json:"-"`

	// DialContext 仅用于测试注入本机 mock SSH 拨号器；生产路径恒为 nil 并走安全拨号校验。
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
	lookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
	dialIP      func(ctx context.Context, network, addr string) (net.Conn, error)
	timeout     time.Duration
}

// ASUSProbeOptions 控制单次 SSH 探测的主机指纹信任策略。
type ASUSProbeOptions struct {
	TrustUnknown               bool
	ResetHostKey               bool
	ExpectedHostKeyFingerprint string
}

// ASUSProbeResult 汇总单次只读 SSH 采集结果与示例预览。
type ASUSProbeResult struct {
	Clients               map[string]M
	RouterModel           string
	OnlineCount           int
	NamedCount            int
	SourcesPresent        M
	SampleDevices         []M
	HostKeySaved          bool
	HostKeyMismatch       bool
	HostKeyFingerprint    string
	OldHostKeyFingerprint string
}

func (u ASUS) sshConfig() sshRouterConfig {
	return sshRouterConfig{
		host:           u.Host,
		port:           u.Port,
		username:       u.Username,
		authMode:       u.AuthMode,
		keySource:      u.KeySource,
		keyPath:        u.KeyPath,
		privateKey:     u.PrivateKey,
		password:       u.Password,
		secretsDir:     u.SecretsDir,
		knownHostsPath: u.KnownHostsPath,
	}
}

// EffectivePort 返回归一化端口（默认 22）。
func (u ASUS) EffectivePort() int {
	return effectiveSSHPort(u.Port, DefaultASUSPort)
}

// EffectiveUsername 返回归一化 SSH 用户名（默认 admin）。
func (u ASUS) EffectiveUsername() string {
	return effectiveSSHUsername(u.Username, DefaultASUSUser)
}

// EffectiveAuthMode 返回实际生效的认证模式（默认推荐 key）。
func (u ASUS) EffectiveAuthMode() string {
	return effectiveSSHAuthMode(u.AuthMode, u.Password, u.PrivateKey, u.KeyPath, u.KeySource)
}

// EffectiveKeySource 返回实际生效的私钥来源。
func (u ASUS) EffectiveKeySource() string {
	return effectiveSSHKeySource(u.KeySource, u.KeyPath)
}

// Addr 返回 host:port 形式的拨号地址。
func (u ASUS) Addr() string {
	if u.Host == "" {
		return ""
	}
	return net.JoinHostPort(u.Host, strconv.Itoa(u.EffectivePort()))
}

// SameConfig 比较两份华硕同步配置是否完全等价（用于并发同步竞态防护）。
func (u ASUS) SameConfig(other ASUS) bool {
	return u.Host == other.Host &&
		u.EffectivePort() == other.EffectivePort() &&
		u.EffectiveUsername() == other.EffectiveUsername() &&
		u.EffectiveAuthMode() == other.EffectiveAuthMode() &&
		u.EffectiveKeySource() == other.EffectiveKeySource() &&
		u.KeyPath == other.KeyPath &&
		u.PrivateKey == other.PrivateKey &&
		u.Password == other.Password
}

// ParseASUSEndpoint 归一化并严格校验华硕路由器 SSH 目标地址、端口与用户名。
func ParseASUSEndpoint(rawHost string, rawPort int, rawUser string) (string, int, string, error) {
	return parseRouterEndpoint(rawHost, rawPort, rawUser, asusSpec)
}

// ValidateASUSPrivateKey 严格校验 PEM/OpenSSH 无口令私钥并返回签名器与 SHA256 指纹。
func ValidateASUSPrivateKey(raw string) (ssh.Signer, string, error) {
	return ValidatePrivateKey(raw)
}

// ValidASUSKeyPath 校验私钥路径是否为无控制字符的规范绝对路径。
func ValidASUSKeyPath(p string) bool {
	return validSSHKeyPath(p)
}

// IsReservedASUSKeyPath 判断给定私钥路径是否等价于系统托管粘贴密钥路径 SECRETS_DIR/asus_id。
func IsReservedASUSKeyPath(keyPath, secretsDir string) bool {
	return isReservedSSHKeyPath(keyPath, secretsDir, "asus_id")
}

// LoadManagedASUSKey 读取面板托管 SSH 私钥（SECRETS_DIR/ssh/id_ed25519）。
func LoadManagedASUSKey(secretsDir string) (string, error) {
	return loadManagedSSHKey(secretsDir)
}

// ReadAndValidateASUSKeyPath 拒绝符号链接与非常规文件并读取校验指定路径私钥。
func ReadAndValidateASUSKeyPath(p string) (string, ssh.Signer, string, error) {
	return readAndValidateSSHKeyPath(p)
}

// RemoveASUSKnownHost 从 asus_known_hosts 中移除指定目标地址的旧指纹记录。
func RemoveASUSKnownHost(knownHostsPath, addr string) error {
	return removeSSHKnownHost(knownHostsPath, addr)
}

// LoadASUS 从 asus.env（或无文件时从 ASUS_* 环境变量回退）加载华硕同步配置。
func LoadASUS(envPath, secretsDir string) ASUS {
	cfg := loadRouterSSHConfig(envPath, secretsDir, asusSpec)
	return ASUS{
		Host:           cfg.host,
		Port:           cfg.port,
		Username:       cfg.username,
		AuthMode:       cfg.authMode,
		KeySource:      cfg.keySource,
		KeyPath:        cfg.keyPath,
		PrivateKey:     cfg.privateKey,
		Password:       cfg.password,
		SecretsDir:     cfg.secretsDir,
		KnownHostsPath: cfg.knownHostsPath,
	}
}

// Configured 返回当前华硕路由器配置是否完整且可用于 SSH 只读同步。
func (u ASUS) Configured() bool {
	return routerSSHConfigured(u.sshConfig(), asusSpec)
}

// KeyFingerprint 返回当前有效私钥的公钥 SHA256 指纹（脱敏展示）。
func (u ASUS) KeyFingerprint() string {
	return routerSSHKeyFingerprint(u.sshConfig())
}

// HostKeyStatus 查询 asus_known_hosts 中当前主机的信任状态与指纹。
func (u ASUS) HostKeyStatus() (bool, string) {
	return sshHostKeyStatus(u.KnownHostsPath, u.Addr())
}

func (u ASUS) text(s string) string {
	return sanitizeSSHText(s, u.Password, u.PrivateKey)
}

func (u ASUS) sanitizeName(raw string) string {
	v := sanitizeSSHName(raw, u.Password, u.PrivateKey)
	switch strings.ToLower(v) {
	case "", "unknown", "default", "new device":
		return ""
	default:
		return v
	}
}

func (u ASUS) unescapeAndSanitizeName(raw string) string {
	s := html.UnescapeString(strings.TrimSpace(raw))
	if strings.Contains(s, "%") {
		if unescaped, err := url.PathUnescape(s); err == nil {
			s = unescaped
		}
	}
	return u.sanitizeName(s)
}

func (u ASUS) execCollect(ctx context.Context, opts ASUSProbeOptions) ([]byte, sshHostKeyState, error) {
	return execRouterSSHCollect(ctx, sshExecParams{
		cfg:          u.sshConfig(),
		spec:         asusSpec,
		collectCmd:   asusCollectCmd,
		trustUnknown: opts.TrustUnknown,
		resetHostKey: opts.ResetHostKey,
		expectedFP:   opts.ExpectedHostKeyFingerprint,
		dialContext:  u.DialContext,
		lookupNetIP:  u.lookupNetIP,
		dialIP:       u.dialIP,
		timeout:      u.timeout,
	})
}

// Probe 执行单次只读 SSH 采集并返回设备映射、源命中统计及最多 5 条示例预览。
func (u ASUS) Probe(ctx context.Context, opts ASUSProbeOptions) (ASUSProbeResult, error) {
	raw, hkState, err := u.execCollect(ctx, opts)
	res := ASUSProbeResult{
		Clients: map[string]M{},
		SourcesPresent: M{
			"dhcp_leases":     false,
			"arp":             false,
			"clientlist":      false,
			"wiredclientlist": false,
			"allwclientlist":  false,
			"nmp_cl_json":     false,
			"nvram":           false,
		},
		SampleDevices:         []M{},
		HostKeySaved:          hkState.saved,
		HostKeyMismatch:       hkState.mismatch,
		HostKeyFingerprint:    hkState.fingerprint,
		OldHostKeyFingerprint: hkState.oldFingerprint,
	}
	if err != nil {
		return res, err
	}
	clients, sources, model, err := u.parseCollectOutput(string(raw))
	if err != nil {
		return res, err
	}
	res.Clients = clients
	res.SourcesPresent = sources
	res.RouterModel = model
	res.OnlineCount, res.NamedCount, res.SampleDevices = summarizeASUSClients(clients)
	return res, nil
}

// Clients 供定时同步与手动刷新调用：允许首次 TOFU 登记，但严禁自动覆写已变更的主机指纹。
func (u ASUS) Clients(ctx context.Context) (map[string]M, error) {
	res, err := u.Probe(ctx, ASUSProbeOptions{TrustUnknown: true})
	if err != nil {
		return nil, err
	}
	return res.Clients, nil
}

type asusSections struct {
	leasesRaw     string
	arpRaw        string
	clientListRaw string
	wiredListRaw  string
	allWListRaw   string
	nmpRaw        string
	nvramRaw      string

	hasLeases     bool
	hasARP        bool
	hasClientList bool
	hasWiredList  bool
	hasAllWList   bool
	hasNMP        bool
	hasNVRAM      bool
}

func splitASUSSections(body string) (asusSections, error) {
	var sec asusSections
	normalized := strings.ReplaceAll(body, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	findMarker := func(start int, mark string) int {
		for i := start; i < len(lines); i++ {
			if lines[i] == mark {
				return i
			}
		}
		return -1
	}

	iBegin := findMarker(0, asusMarkBegin)
	if iBegin < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少起始标记）")
	}
	iLeases := findMarker(iBegin+1, asusMarkLeases)
	if iLeases < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少租约段标记）")
	}
	iARP := findMarker(iLeases+1, asusMarkARP)
	if iARP < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少 ARP 段标记）")
	}
	iClientList := findMarker(iARP+1, asusMarkClientList)
	if iClientList < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少无线客户端段标记）")
	}
	iWiredList := findMarker(iClientList+1, asusMarkWiredList)
	if iWiredList < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少有线客户端段标记）")
	}
	iAllWList := findMarker(iWiredList+1, asusMarkAllWList)
	if iAllWList < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少无线详情段标记）")
	}
	iNMP := findMarker(iAllWList+1, asusMarkNMP)
	if iNMP < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少设备缓存段标记）")
	}
	iNVRAM := findMarker(iNMP+1, asusMarkNVRAM)
	if iNVRAM < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（缺少 NVRAM 段标记）")
	}
	iEnd := findMarker(iNVRAM+1, asusMarkEnd)
	if iEnd < 0 {
		return sec, errors.New("华硕路由器 SSH 采样输出不完整（连接可能被截断）")
	}

	extract := func(slice []string) (string, bool) {
		if len(slice) == 0 || slice[0] != asusMarkPresent {
			return "", false
		}
		return strings.Join(slice[1:], "\n"), true
	}

	sec.leasesRaw, sec.hasLeases = extract(lines[iLeases+1 : iARP])
	sec.arpRaw, sec.hasARP = extract(lines[iARP+1 : iClientList])
	sec.clientListRaw, sec.hasClientList = extract(lines[iClientList+1 : iWiredList])
	sec.wiredListRaw, sec.hasWiredList = extract(lines[iWiredList+1 : iAllWList])
	sec.allWListRaw, sec.hasAllWList = extract(lines[iAllWList+1 : iNMP])
	sec.nmpRaw, sec.hasNMP = extract(lines[iNMP+1 : iNVRAM])
	sec.nvramRaw, sec.hasNVRAM = extract(lines[iNVRAM+1 : iEnd])
	return sec, nil
}

type asusLease struct {
	ip       string
	mac      string
	hostname string
	exp      int64
	sdnIdx   int
}

type asusARPEntry struct {
	ip    string
	mac   string
	iface string
}

type asusWirelessOnline struct {
	ip      string
	mac     string
	band    string
	nodeMAC string
}

type asusAllWInfo struct {
	band   string
	sdnIdx int
	ifname string
}

type asusNMPInfo struct {
	name     string
	nickName string
	vendor   string
	sdnIdx   int
	wireless string
}

type asusStaticEntry struct {
	mac      string
	ip       string
	hostname string
}

func (u ASUS) parseASUSLeases(raw string) []asusLease {
	var out []asusLease
	currentSDN := 0
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, asusMarkLeaseFile) {
			path := strings.TrimPrefix(line, asusMarkLeaseFile)
			currentSDN = 0
			if m := asusLeaseSDNFileRE.FindStringSubmatch(filepath.Base(path)); len(m) == 2 {
				if idx, err := strconv.Atoi(m[1]); err == nil && idx > 0 {
					currentSDN = idx
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || exp < 0 {
			continue
		}
		mac := normalizeSSHMAC(fields[1])
		ip := normalizeSSHIP(fields[2])
		if ip == "" || mac == "" {
			continue
		}
		out = append(out, asusLease{
			ip:       ip,
			mac:      mac,
			hostname: u.sanitizeName(fields[3]),
			exp:      exp,
			sdnIdx:   currentSDN,
		})
	}
	return out
}

func (u ASUS) parseASUSARP(raw string) []asusARPEntry {
	var out []asusARPEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "ip address") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		ip := normalizeSSHIP(fields[0])
		if ip == "" {
			continue
		}
		flags, err := strconv.ParseUint(fields[2], 0, 32)
		if err != nil || (flags&0x2) == 0 {
			continue
		}
		mac := normalizeSSHMAC(fields[3])
		if mac == "" {
			continue
		}
		out = append(out, asusARPEntry{
			ip:    ip,
			mac:   mac,
			iface: u.sanitizeName(fields[5]),
		})
	}
	return out
}

func extractJSONObject(raw string) []byte {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ";")
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if s[0] != '{' {
		start := strings.IndexByte(s, '{')
		end := strings.LastIndexByte(s, '}')
		if start < 0 || end <= start {
			return nil
		}
		s = s[start : end+1]
	}
	return []byte(s)
}

func asusJSONString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case json.Number:
		return strings.TrimSpace(x.String())
	default:
		return ""
	}
}

func asusJSONInt(m map[string]any, key string) int {
	s := asusJSONString(m, key)
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func parseASUSClientList(raw string) map[string]asusWirelessOnline {
	out := map[string]asusWirelessOnline{}
	data := extractJSONObject(raw)
	if len(data) == 0 {
		return out
	}
	var nodes map[string]json.RawMessage
	if err := json.Unmarshal(data, &nodes); err != nil {
		return out
	}
	for nodeKey, nodeRaw := range nodes {
		nodeMAC := normalizeSSHMAC(nodeKey)
		var bands map[string]json.RawMessage
		if err := json.Unmarshal(nodeRaw, &bands); err != nil {
			continue
		}
		for band, bandRaw := range bands {
			var devs map[string]json.RawMessage
			if err := json.Unmarshal(bandRaw, &devs); err != nil {
				continue
			}
			for devKey, devRaw := range devs {
				mac := normalizeSSHMAC(devKey)
				if mac == "" {
					continue
				}
				var info map[string]any
				_ = json.Unmarshal(devRaw, &info)
				ip := normalizeSSHIP(asusJSONString(info, "ip"))
				prev, exists := out[mac]
				if !exists || (prev.ip == "" && ip != "") {
					out[mac] = asusWirelessOnline{
						ip:      ip,
						mac:     mac,
						band:    strings.TrimSpace(band),
						nodeMAC: nodeMAC,
					}
				}
			}
		}
	}
	return out
}

func parseASUSWiredClientList(raw string) map[string]string {
	out := map[string]string{}
	data := extractJSONObject(raw)
	if len(data) == 0 {
		return out
	}
	var nodes map[string]json.RawMessage
	if err := json.Unmarshal(data, &nodes); err != nil {
		return out
	}
	for nodeKey, nodeRaw := range nodes {
		nodeMAC := normalizeSSHMAC(nodeKey)
		var devs map[string]json.RawMessage
		if err := json.Unmarshal(nodeRaw, &devs); err != nil {
			continue
		}
		for devKey := range devs {
			mac := normalizeSSHMAC(devKey)
			if mac == "" {
				continue
			}
			out[mac] = nodeMAC
		}
	}
	return out
}

func (u ASUS) parseASUSAllWClientList(raw string) map[string]asusAllWInfo {
	out := map[string]asusAllWInfo{}
	data := extractJSONObject(raw)
	if len(data) == 0 {
		return out
	}
	var nodes map[string]json.RawMessage
	if err := json.Unmarshal(data, &nodes); err != nil {
		return out
	}
	for _, nodeRaw := range nodes {
		var bands map[string]json.RawMessage
		if err := json.Unmarshal(nodeRaw, &bands); err != nil {
			continue
		}
		for band, bandRaw := range bands {
			var devs map[string]json.RawMessage
			if err := json.Unmarshal(bandRaw, &devs); err != nil {
				continue
			}
			for devKey, devRaw := range devs {
				mac := normalizeSSHMAC(devKey)
				if mac == "" {
					continue
				}
				var info map[string]any
				if err := json.Unmarshal(devRaw, &info); err != nil {
					continue
				}
				out[mac] = asusAllWInfo{
					band:   strings.TrimSpace(band),
					sdnIdx: asusJSONInt(info, "sdn_idx"),
					ifname: u.sanitizeName(asusJSONString(info, "ifname")),
				}
			}
		}
	}
	return out
}

func (u ASUS) parseASUSNMP(raw string) map[string]asusNMPInfo {
	out := map[string]asusNMPInfo{}
	data := extractJSONObject(raw)
	if len(data) == 0 {
		return out
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return out
	}
	for key, entryRaw := range entries {
		var info map[string]any
		if err := json.Unmarshal(entryRaw, &info); err != nil {
			continue
		}
		mac := normalizeSSHMAC(asusJSONString(info, "mac"))
		if mac == "" {
			mac = normalizeSSHMAC(key)
		}
		if mac == "" {
			continue
		}
		out[mac] = asusNMPInfo{
			name:     u.unescapeAndSanitizeName(asusJSONString(info, "name")),
			nickName: u.unescapeAndSanitizeName(asusJSONString(info, "nickName")),
			vendor:   u.sanitizeName(asusJSONString(info, "vendor")),
			sdnIdx:   asusJSONInt(info, "sdn_idx"),
			wireless: asusJSONString(info, "wireless"),
		}
	}
	return out
}

func parseASUSNVRAM(raw string) map[string]string {
	kv := map[string]string{}
	curKey := ""
	var curVal []string
	flush := func() {
		if curKey == "" {
			return
		}
		kv[curKey] = strings.TrimSpace(strings.Join(curVal, "\n"))
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, asusMarkKV) {
			flush()
			curKey = strings.TrimSpace(strings.TrimPrefix(line, asusMarkKV))
			curVal = nil
			continue
		}
		if curKey != "" {
			curVal = append(curVal, line)
		}
	}
	flush()
	return kv
}

func (u ASUS) parseASUSCustomClientList(raw string) map[string]string {
	out := map[string]string{}
	for _, rec := range strings.Split(raw, "<") {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		fields := strings.Split(rec, ">")
		if len(fields) < 2 {
			continue
		}
		name := u.unescapeAndSanitizeName(fields[0])
		mac := normalizeSSHMAC(fields[1])
		if mac != "" && name != "" {
			out[mac] = name
		}
	}
	return out
}

func (u ASUS) parseASUSDHCPStaticList(raw string) []asusStaticEntry {
	var out []asusStaticEntry
	for _, rec := range strings.Split(raw, "<") {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		fields := strings.Split(rec, ">")
		if len(fields) < 3 {
			continue
		}
		mac := normalizeSSHMAC(fields[0])
		ip := normalizeSSHIP(fields[1])
		if mac == "" && ip == "" {
			continue
		}
		var hostRaw string
		if len(fields) == 3 {
			hostRaw = fields[2]
		} else {
			// Merlin / 388+ / 3006 四字段格式：<MAC>IP>DNS>HOST
			hostRaw = fields[3]
			if strings.TrimSpace(hostRaw) == "" {
				if cand := strings.TrimSpace(fields[2]); cand != "" {
					if _, err := netip.ParseAddr(cand); err != nil {
						hostRaw = cand
					}
				}
			}
		}
		out = append(out, asusStaticEntry{
			mac:      mac,
			ip:       ip,
			hostname: u.unescapeAndSanitizeName(hostRaw),
		})
	}
	return out
}

func (u ASUS) parseASUSSDNRL(raw string) map[int]string {
	out := map[int]string{}
	for _, rec := range strings.Split(raw, "<") {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		fields := strings.Split(rec, ">")
		if len(fields) < 2 {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimSpace(fields[0]))
		if err != nil || idx <= 0 {
			continue
		}
		name := u.sanitizeName(fields[1])
		if name != "" {
			out[idx] = name
		}
	}
	return out
}

func normalizeCompanyToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = asusWordTrimRE.ReplaceAllString(s, " ")
	noise := map[string]bool{
		"co": true, "ltd": true, "inc": true, "corp": true,
		"corporation": true, "llc": true, "gmbh": true, "limited": true,
		"company": true, "sa": true, "bv": true, "plc": true,
	}
	var kept []string
	for _, f := range strings.Fields(s) {
		if noise[f] {
			continue
		}
		kept = append(kept, f)
	}
	return strings.Join(kept, " ")
}

func isASUSPlaceholderOrIdentity(name, mac, ip string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "unknown" || low == "default" || low == "new device" || low == "*" || low == "-" || low == "?" || low == "(none)" {
		return true
	}
	if ip != "" && low == strings.ToLower(ip) {
		return true
	}
	if mac != "" {
		compactName := strings.NewReplacer(":", "", "-", "", ".", "").Replace(low)
		compactMAC := strings.NewReplacer(":", "", "-", "").Replace(strings.ToLower(mac))
		if compactName == compactMAC {
			return true
		}
	}
	return false
}

// isASUSOUIFallbackName 识别 nmp_cl_json.js 中由 OUI 厂商名截断生成的伪设备名（例如 "EliteGroup Computer Systems Co."）。
func isASUSOUIFallbackName(name, vendor, mac, ip string) bool {
	if isASUSPlaceholderOrIdentity(name, mac, ip) {
		return true
	}
	if vendor == "" {
		return false
	}
	nLow := strings.ToLower(strings.TrimSpace(name))
	vLow := strings.ToLower(strings.TrimSpace(vendor))
	if nLow == vLow {
		return true
	}
	if len(nLow) >= 4 && strings.HasPrefix(vLow, nLow) {
		return true
	}
	normN := normalizeCompanyToken(name)
	normV := normalizeCompanyToken(vendor)
	if normN != "" && normN == normV {
		return true
	}
	return false
}

func matchASUSSSID(kv map[string]string, ifname, band string, sanitize func(string) string) string {
	if ifname != "" {
		if s := sanitize(kv[ifname+"_ssid"]); s != "" {
			return s
		}
	}
	switch strings.ToUpper(strings.TrimSpace(band)) {
	case "2G", "2.4G", "2.4GHZ":
		return sanitize(kv["wl0_ssid"])
	case "5G", "5G1", "5GHZ":
		return sanitize(kv["wl1_ssid"])
	case "5G2", "6G", "6GHZ":
		if s := sanitize(kv["wl2_ssid"]); s != "" {
			return s
		}
		return sanitize(kv["wl1_ssid"])
	}
	return ""
}

func (u ASUS) parseCollectOutput(raw string) (map[string]M, M, string, error) {
	sec, err := splitASUSSections(raw)
	if err != nil {
		return nil, nil, "", err
	}
	sources := M{
		"dhcp_leases":     sec.hasLeases,
		"arp":             sec.hasARP,
		"clientlist":      sec.hasClientList,
		"wiredclientlist": sec.hasWiredList,
		"allwclientlist":  sec.hasAllWList,
		"nmp_cl_json":     sec.hasNMP,
		"nvram":           sec.hasNVRAM,
	}
	if !sec.hasLeases && !sec.hasARP && !sec.hasClientList && !sec.hasWiredList && !sec.hasAllWList && !sec.hasNMP && !sec.hasNVRAM {
		return nil, sources, "", errors.New("华硕路由器未找到可读的设备数据源")
	}

	var leases []asusLease
	if sec.hasLeases {
		leases = u.parseASUSLeases(sec.leasesRaw)
	}
	var arpEntries []asusARPEntry
	if sec.hasARP {
		arpEntries = u.parseASUSARP(sec.arpRaw)
	}
	wirelessOnline := map[string]asusWirelessOnline{}
	if sec.hasClientList {
		wirelessOnline = parseASUSClientList(sec.clientListRaw)
	}
	wiredOnline := map[string]string{}
	if sec.hasWiredList {
		wiredOnline = parseASUSWiredClientList(sec.wiredListRaw)
	}
	allWInfo := map[string]asusAllWInfo{}
	if sec.hasAllWList {
		allWInfo = u.parseASUSAllWClientList(sec.allWListRaw)
	}
	nmp := map[string]asusNMPInfo{}
	if sec.hasNMP {
		nmp = u.parseASUSNMP(sec.nmpRaw)
	}

	nvram := map[string]string{}
	customByMAC := map[string]string{}
	var staticEntries []asusStaticEntry
	sdnNames := map[int]string{}
	routerModel := ""
	routerIP := ""
	routerMAC := ""
	if sec.hasNVRAM {
		nvram = parseASUSNVRAM(sec.nvramRaw)
		customByMAC = u.parseASUSCustomClientList(nvram["custom_clientlist"])
		staticEntries = u.parseASUSDHCPStaticList(nvram["dhcp_staticlist"])
		sdnNames = u.parseASUSSDNRL(nvram["sdn_rl"])
		routerModel = u.sanitizeName(nvram["model"])
		routerIP = normalizeSSHIP(nvram["lan_ipaddr"])
		routerMAC = normalizeSSHMAC(nvram["lan_hwaddr"])
	}

	type record struct {
		ip             string
		mac            string
		source         string
		isSelf         bool
		online         bool
		arpIface       string
		leaseHostname  string
		leaseSDNIdx    int
		staticHostname string
	}

	records := map[string]*record{}
	arpByMAC := map[string]asusARPEntry{}
	for _, a := range arpEntries {
		arpByMAC[a.mac] = a
	}

	// 1. 路由器自身条目
	if routerIP != "" && routerMAC != "" {
		records[routerIP] = &record{
			ip:     routerIP,
			mac:    routerMAC,
			source: "asus-router",
			isSelf: true,
			online: true,
		}
	}

	// 2. 在线无线 clientlist.json（高权威度）
	wirelessIPs := make([]asusWirelessOnline, 0, len(wirelessOnline))
	for _, w := range wirelessOnline {
		if w.ip != "" {
			wirelessIPs = append(wirelessIPs, w)
		}
	}
	sort.Slice(wirelessIPs, func(i, j int) bool {
		if wirelessIPs[i].ip != wirelessIPs[j].ip {
			return wirelessIPs[i].ip < wirelessIPs[j].ip
		}
		return wirelessIPs[i].mac < wirelessIPs[j].mac
	})
	for _, w := range wirelessIPs {
		rec := records[w.ip]
		if rec == nil {
			src := "asus-wireless"
			if isASUSWiredBand(w.band) {
				src = "asus-wired"
			}
			records[w.ip] = &record{
				ip:     w.ip,
				mac:    w.mac,
				source: src,
				online: true,
			}
			continue
		}
		if rec.mac == w.mac {
			rec.online = true
		}
	}

	// 3. 内核 ARP（在线且具备接口信息）
	for _, a := range arpEntries {
		rec := records[a.ip]
		if rec == nil {
			records[a.ip] = &record{
				ip:       a.ip,
				mac:      a.mac,
				source:   "asus-arp",
				online:   true,
				arpIface: a.iface,
			}
			continue
		}
		if rec.mac == a.mac {
			rec.online = true
			if rec.arpIface == "" {
				rec.arpIface = a.iface
			}
		}
	}

	// 4. DHCP 租约（若 IP 已被其他在线 MAC 占用，则不跨 MAC 混并）
	for _, l := range leases {
		rec := records[l.ip]
		if rec == nil {
			records[l.ip] = &record{
				ip:            l.ip,
				mac:           l.mac,
				source:        "asus-dhcp-lease",
				online:        false,
				leaseHostname: l.hostname,
				leaseSDNIdx:   l.sdnIdx,
			}
			continue
		}
		if rec.mac == l.mac {
			if rec.leaseHostname == "" && l.hostname != "" {
				rec.leaseHostname = l.hostname
			}
			if rec.leaseSDNIdx == 0 && l.sdnIdx > 0 {
				rec.leaseSDNIdx = l.sdnIdx
			}
		}
	}

	// 5. dhcp_staticlist（若 IP 已被其他 MAC 占用，则不跨 MAC 混并）
	staticHostByMAC := map[string]string{}
	for _, st := range staticEntries {
		if st.mac != "" && st.hostname != "" && staticHostByMAC[st.mac] == "" {
			staticHostByMAC[st.mac] = st.hostname
		}
		if st.ip == "" || st.mac == "" {
			continue
		}
		rec := records[st.ip]
		if rec == nil {
			records[st.ip] = &record{
				ip:             st.ip,
				mac:            st.mac,
				source:         "asus-static",
				online:         false,
				staticHostname: st.hostname,
			}
			continue
		}
		if rec.mac == st.mac && rec.staticHostname == "" && st.hostname != "" {
			rec.staticHostname = st.hostname
		}
	}

	// 6. 按 MAC 严格补齐字段（绝不跨 MAC 合并，也不从 nmp_cl_json.js 生成无 IP 条目）
	clients := map[string]M{}
	for ip, rec := range records {
		mac := rec.mac
		if mac == "" {
			continue
		}
		infoNMP, hasNMP := nmp[mac]
		wInfo, inClientList := wirelessOnline[mac]
		inWireless := inClientList && !isASUSWiredBand(wInfo.band)
		_, inWired := wiredOnline[mac]
		if inClientList && isASUSWiredBand(wInfo.band) {
			inWired = true
		}
		awInfo, inAllW := allWInfo[mac]

		online := rec.online || rec.isSelf || inWireless || inWired
		if _, inARP := arpByMAC[mac]; inARP {
			online = true
		}

		vendor := ""
		if hasNMP && !isASUSPlaceholderOrIdentity(infoNMP.vendor, mac, ip) {
			vendor = infoNMP.vendor
		}
		if rec.isSelf && vendor == "" {
			vendor = "ASUSTek"
		}

		var wiredVal *bool
		setWired := func(v bool) {
			b := v
			wiredVal = &b
		}
		switch {
		case rec.isSelf || inWired:
			setWired(true)
		case inWireless || inAllW:
			setWired(false)
		case hasNMP && infoNMP.wireless == "1":
			setWired(false)
		}

		staticHost := rec.staticHostname
		if staticHost == "" {
			staticHost = staticHostByMAC[mac]
		}
		hostname := api.Or(rec.leaseHostname, staticHost)
		if rec.isSelf && hostname == "" {
			hostname = routerModel
		}

		name := ""
		if cn := customByMAC[mac]; cn != "" && !isASUSPlaceholderOrIdentity(cn, mac, ip) {
			name = cn
		}
		if name == "" && hasNMP && infoNMP.nickName != "" && !isASUSPlaceholderOrIdentity(infoNMP.nickName, mac, ip) {
			name = infoNMP.nickName
		}
		if name == "" && staticHost != "" && !isASUSPlaceholderOrIdentity(staticHost, mac, ip) {
			name = staticHost
		}
		if name == "" && rec.leaseHostname != "" && !isASUSPlaceholderOrIdentity(rec.leaseHostname, mac, ip) {
			name = rec.leaseHostname
		}
		if name == "" && hasNMP && infoNMP.name != "" && !isASUSOUIFallbackName(infoNMP.name, infoNMP.vendor, mac, ip) {
			name = infoNMP.name
		}
		if name == "" && rec.isSelf {
			name = routerModel
		}

		network := ""
		sdnIdx := 0
		if inAllW && awInfo.sdnIdx > 0 {
			sdnIdx = awInfo.sdnIdx
		} else if rec.leaseSDNIdx > 0 {
			sdnIdx = rec.leaseSDNIdx
		} else if hasNMP && infoNMP.sdnIdx > 0 {
			sdnIdx = infoNMP.sdnIdx
		}
		if sdnIdx > 0 {
			network = sdnNames[sdnIdx]
		}
		if network == "" && (inAllW || inWireless) {
			band := awInfo.band
			if band == "" {
				band = wInfo.band
			}
			network = matchASUSSSID(nvram, awInfo.ifname, band, u.sanitizeName)
		}
		if network == "" {
			network = rec.arpIface
		}

		entry := M{
			"source":   rec.source,
			"name":     name,
			"hostname": hostname,
			"mac":      mac,
			"online":   online,
		}
		if vendor != "" {
			entry["vendor"] = vendor
		}
		if network != "" {
			entry["network"] = network
		}
		if rec.isSelf && routerModel != "" {
			entry["model"] = routerModel
		}
		if wiredVal != nil {
			entry["wired"] = *wiredVal
		}
		clients[ip] = entry
	}

	return clients, sources, routerModel, nil
}

func isASUSWiredBand(band string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(band)), "wired")
}

func summarizeASUSClients(clients map[string]M) (int, int, []M) {
	type item struct {
		ip      string
		name    string
		mac     string
		vendor  string
		network string
		wired   *bool
		online  bool
		source  string
		rank    int
	}
	list := make([]item, 0, len(clients))
	onlineCount := 0
	namedCount := 0
	for ip, c := range clients {
		name := api.Or(api.S(c, "name"), api.S(c, "hostname"))
		online := c["online"] == true
		if online {
			onlineCount++
		}
		if name != "" {
			namedCount++
		}
		rank := 3
		switch {
		case name != "" && online:
			rank = 0
		case name != "" && !online:
			rank = 1
		case name == "" && online:
			rank = 2
		}
		var wired *bool
		if w, ok := c["wired"].(bool); ok {
			b := w
			wired = &b
		}
		list = append(list, item{
			ip:      ip,
			name:    name,
			mac:     api.S(c, "mac"),
			vendor:  api.S(c, "vendor"),
			network: api.S(c, "network"),
			wired:   wired,
			online:  online,
			source:  api.S(c, "source"),
			rank:    rank,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].rank != list[j].rank {
			return list[i].rank < list[j].rank
		}
		return list[i].ip < list[j].ip
	})
	limit := min(5, len(list))
	samples := make([]M, 0, limit)
	for _, it := range list[:limit] {
		row := M{
			"ip":     it.ip,
			"name":   it.name,
			"mac":    it.mac,
			"online": it.online,
			"source": it.source,
		}
		if it.vendor != "" {
			row["vendor"] = it.vendor
		}
		if it.network != "" {
			row["network"] = it.network
		}
		if it.wired != nil {
			row["wired"] = *it.wired
		}
		samples = append(samples, row)
	}
	return onlineCount, namedCount, samples
}
