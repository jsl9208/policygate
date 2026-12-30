package remoteaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/store"
)

const etPath = "remote-access/easytier.json"

var etDevNamePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)

type EasyTier struct {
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

func defaultEasyTier() EasyTier {
	return EasyTier{
		Hostname:      "policygate-gateway",
		DHCP:          true,
		DevName:       "et0",
		MultiThread:   true,
		RPCPort:       15888,
		Peers:         []string{},
		ProxyNetworks: []string{},
		Listeners:     []string{},
	}
}

func (c *EasyTier) validate() error {
	c.NetworkName = strings.TrimSpace(c.NetworkName)
	c.Hostname = strings.TrimSpace(c.Hostname)
	if c.Hostname == "" {
		c.Hostname = "policygate-gateway"
	}
	c.DevName = strings.TrimSpace(c.DevName)
	if c.DevName == "" {
		c.DevName = "et0"
	}
	if c.RPCPort == 0 {
		c.RPCPort = 15888
	}
	c.IPv4 = strings.TrimSpace(c.IPv4)
	if c.Peers == nil {
		c.Peers = []string{}
	}
	if c.ProxyNetworks == nil {
		c.ProxyNetworks = []string{}
	}
	if c.Listeners == nil {
		c.Listeners = []string{}
	}

	if !hostnamePattern.MatchString(c.Hostname) {
		return errors.New("主机名仅支持字母、数字和短横线，最长 63 个字符")
	}
	if !etDevNamePattern.MatchString(c.DevName) {
		return errors.New("网卡名需以字母开头，仅支持字母、数字、下划线和短横线，最长 15 个字符")
	}
	if c.RPCPort < 1024 || c.RPCPort > 65535 {
		return errors.New("本地 RPC 端口范围应为 1024–65535")
	}
	if etHasControlOrSpace(c.NetworkName) || len(c.NetworkName) > 64 {
		return errors.New("组网名称不可包含空格或控制字符，最长 64 个字符")
	}
	if c.Enabled && c.NetworkName == "" {
		return errors.New("启用 EasyTier 时必须填写组网名称")
	}
	if len(c.NetworkSecret) > 256 || etHasControl(c.NetworkSecret) {
		return errors.New("组网密钥格式无效（不可包含换行或控制字符，最长 256 字符）")
	}

	if c.DHCP {
		c.IPv4 = ""
	} else if c.IPv4 != "" {
		norm, err := normalizePanelEasyTierIPv4(c.IPv4)
		if err != nil {
			return err
		}
		c.IPv4 = norm
	}

	if len(c.Peers) > 32 {
		return errors.New("对端/中继节点最多配置 32 条")
	}
	peers := make([]string, 0, len(c.Peers))
	for _, raw := range c.Peers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if err := validatePanelEasyTierURI(s, "对端/中继"); err != nil {
			return err
		}
		peers = append(peers, s)
	}
	c.Peers = peers

	if len(c.ProxyNetworks) > 64 {
		return errors.New("公布网段最多配置 64 条")
	}
	cidrs := make([]string, 0, len(c.ProxyNetworks))
	for _, raw := range c.ProxyNetworks {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 || p.Addr().Is4In6() {
			return errors.New("请输入有效的公布网段 CIDR，默认路由请使用出口节点开关")
		}
		cidrs = append(cidrs, p.Masked().String())
	}
	c.ProxyNetworks = cidrs

	if len(c.Listeners) > 16 {
		return errors.New("本地监听地址最多配置 16 条")
	}
	listeners := make([]string, 0, len(c.Listeners))
	for _, raw := range c.Listeners {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if err := validatePanelEasyTierURI(s, "本地监听"); err != nil {
			return err
		}
		listeners = append(listeners, s)
	}
	c.Listeners = listeners
	return nil
}

func normalizePanelEasyTierIPv4(raw string) (string, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Addr().IsUnspecified() || p.Bits() == 0 || p.Bits() > 32 {
			return "", errors.New("虚拟 IPv4 格式无效，例如 10.0.0.1/24")
		}
		return p.String(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() || addr.IsUnspecified() {
		return "", errors.New("虚拟 IPv4 格式无效，例如 10.0.0.1/24")
	}
	return addr.String() + "/24", nil
}

func validatePanelEasyTierURI(raw, label string) error {
	if len(raw) > 256 || etHasControlOrSpace(raw) {
		return errors.New(label + " URI 格式无效")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New(label + " URI 格式无效")
	}
	switch strings.ToLower(u.Scheme) {
	case "tcp", "udp", "wg", "ws", "wss", "quic":
	default:
		return errors.New(label + "仅支持 tcp / udp / wg / ws / wss / quic 协议")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return errors.New(label + " URI 不可包含用户名、查询参数或锚点")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return errors.New(label + " URI 必须包含主机名与端口，例如 tcp://public.easytier.top:11010")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New(label + " URI 端口范围无效")
	}
	return nil
}

func etHasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func etHasControlOrSpace(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func ParseEasyTier(raw []byte) (EasyTier, error) {
	c := defaultEasyTier()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || dec.Decode(&c) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return c, os.ErrInvalid
	}
	return c, c.validate()
}

func LoadEasyTier(root string) (EasyTier, error) {
	raw, err := store.ReadFile(root, etPath)
	if errors.Is(err, os.ErrNotExist) {
		return defaultEasyTier(), nil
	}
	if err != nil {
		return EasyTier{}, err
	}
	return ParseEasyTier(raw)
}

func (c EasyTier) Public() M {
	c.NetworkSecret = ""
	raw, _ := json.Marshal(c)
	var out M
	_ = json.Unmarshal(raw, &out)
	return out
}

func (c EasyTier) applyBody() M {
	raw, _ := json.Marshal(c)
	var out M
	_ = json.Unmarshal(raw, &out)
	return out
}

func (a *Service) RegisterEasyTier(m *http.ServeMux) {
	for _, method := range []string{"GET", "PUT"} {
		api.Bind(m, method+" "+baseURL+"/easytier", func(r *http.Request, b M) (M, *api.Failure) {
			if r.Method == "PUT" && !auth.SameOrigin(r) {
				return api.Fail(403, "跨站请求被拒绝")
			}
			var snapshot M
			if a.Kernel != nil {
				snapshot = a.Kernel.Resolve(false, true)
			}
			a.Remote.Lock()
			c, err := LoadEasyTier(a.SecretsDir)
			if err != nil {
				a.Remote.Unlock()
				return api.Fail(500, "无法读取 EasyTier 配置")
			}
			if r.Method == "PUT" {
				clear, ok := b["clear_network_secret"].(bool)
				if _, exists := b["clear_network_secret"]; exists && !ok {
					a.Remote.Unlock()
					return api.Bad("清空密钥参数无效")
				}
				delete(b, "clear_network_secret")
				fields := c.Public()
				for name, value := range b {
					if value == nil || (name != "network_secret" && fields[name] == nil) {
						a.Remote.Unlock()
						return api.Bad("EasyTier 配置项无效")
					}
				}
				if clear && b["network_secret"] != nil && b["network_secret"] != "" {
					a.Remote.Unlock()
					return api.Bad("不能同时更新和清空密钥")
				}
				if clear {
					c.NetworkSecret = ""
				}
				if b["network_secret"] == "" {
					delete(b, "network_secret")
				}
				raw, _ := json.Marshal(b)
				if json.Unmarshal(raw, &c) != nil {
					a.Remote.Unlock()
					return api.Bad("EasyTier 配置格式无效")
				}
				if err := c.validate(); err != nil {
					a.Remote.Unlock()
					return api.Bad(err.Error())
				}
				if store.WriteJSON(filepath.Join(a.SecretsDir, etPath), c) != nil {
					a.Remote.Unlock()
					return api.Fail(500, "无法保存 EasyTier 配置")
				}
			}
			a.Remote.Unlock()

			if r.Method == "PUT" {
				return a.buildEasyTierSyncView(r.Context(), c, snapshot), nil
			}
			queryPeers := r.URL.Query().Get("peers") != "0"
			return a.buildEasyTierGetView(r.Context(), c, snapshot, queryPeers), nil
		})
	}

	api.Bind(m, "POST "+baseURL+"/easytier/sync", func(r *http.Request, _ M) (M, *api.Failure) {
		if !auth.SameOrigin(r) {
			return api.Fail(403, "跨站请求被拒绝")
		}
		snapshot := a.Kernel.Resolve(false, true)
		a.Remote.RLock()
		c, err := LoadEasyTier(a.SecretsDir)
		a.Remote.RUnlock()
		if err != nil {
			return api.Fail(500, "无法读取 EasyTier 配置")
		}
		return a.buildEasyTierSyncView(r.Context(), c, snapshot), nil
	})
}

func (a *Service) easyTierDriverSupport() (bool, string, string) {
	meta := a.Drivers.Current().Metadata()
	driverName := str(meta, "driver_name")
	switch {
	case meta["deployment_mode"] == "client_only":
		return false, driverName, "仅客户端模式不支持托管网关侧 EasyTier"
	case driverName != "native_agent":
		return false, driverName, "托管 EasyTier 需要原生网关驱动（native_agent）"
	case meta["is_uds_transport"] != true:
		return false, driverName, "托管 EasyTier 需要本地 Unix Socket（UDS）通道"
	default:
		return true, driverName, ""
	}
}

func (a *Service) buildEasyTierBaseView(c EasyTier, snapshot M) M {
	udsOK, driverName, reason := a.easyTierDriverSupport()
	out := c.Public()
	out["has_network_secret"] = c.NetworkSecret != ""
	out["network_secret_preview"] = ""
	if c.NetworkSecret != "" {
		out["network_secret_preview"] = "••••••••"
	}
	out["suggested_route"] = str(obj(snapshot["runtime_hints"]), "lan_prefix")
	out["driver"] = driverName
	out["uds_supported"] = udsOK
	out["unsupported_reason"] = reason
	return out
}

func (a *Service) buildEasyTierGetView(ctx context.Context, c EasyTier, snapshot M, queryPeers bool) M {
	out := a.buildEasyTierBaseView(c, snapshot)
	if out["uds_supported"] != true {
		out["status"] = nil
		return out
	}
	path := "/v1/easytier/status"
	if !queryPeers {
		path += "?peers=0"
	}
	gw, err := a.call(ctx, "GET", path, nil)
	if err != nil || gw == nil {
		out["status"] = nil
		out["gateway_error"] = "无法连接网关控制进程以获取 EasyTier 状态"
		return out
	}
	out["status"] = gw
	return out
}

func (a *Service) buildEasyTierSyncView(ctx context.Context, c EasyTier, snapshot M) M {
	out := a.buildEasyTierBaseView(c, snapshot)
	if out["uds_supported"] != true {
		out["status"] = nil
		out["sync_ok"] = false
		out["sync_error_code"] = "ET_UDS_REQUIRED"
		out["sync_error"] = str(out, "unsupported_reason")
		return out
	}

	var (
		res M
		err error
	)
	if c.Enabled {
		res, err = a.call(ctx, "POST", "/v1/easytier/apply", c.applyBody())
	} else {
		res, err = a.call(ctx, "POST", "/v1/easytier/stop", M{})
	}
	if err != nil {
		out["sync_ok"] = false
		out["sync_error_code"] = api.Or(str(res, "error_code"), "ET_SYNC_FAILED")
		out["sync_error"] = api.Or(str(res, "error"), "配置已保存，但未能同步到网关 EasyTier 进程")
		if gw, stErr := a.call(ctx, "GET", "/v1/easytier/status?peers=0", nil); stErr == nil {
			out["status"] = gw
		} else {
			out["status"] = nil
		}
		return out
	}

	out["sync_ok"] = true
	out["sync_error_code"] = ""
	out["sync_error"] = ""
	if st := obj(res["status"]); st != nil {
		out["status"] = st
	} else if gw, stErr := a.call(ctx, "GET", "/v1/easytier/status", nil); stErr == nil {
		out["status"] = gw
	}
	return out
}
