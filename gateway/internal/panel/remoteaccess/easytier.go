package remoteaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/store"
)

const etPath = "remote-access/easytier.json"

type EasyTier gateway.EasyTierApplySpec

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
	return gateway.ValidateEasyTierSpec((*gateway.EasyTierApplySpec)(c))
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

// SyncEasyTier pushes the persisted EasyTier config (apply or stop) to gateway-ctl.
// Called after backup restore so the running EasyTier process matches restored disk state.
func (a *Service) SyncEasyTier(ctx context.Context) error {
	udsOK, _, _ := a.easyTierDriverSupport()
	if !udsOK {
		return nil
	}
	a.Remote.RLock()
	c, err := LoadEasyTier(a.SecretsDir)
	a.Remote.RUnlock()
	if err != nil {
		return err
	}
	var res M
	if c.Enabled {
		res, err = a.call(ctx, "POST", "/v1/easytier/apply", c.applyBody())
	} else {
		res, err = a.call(ctx, "POST", "/v1/easytier/stop", M{})
	}
	if err != nil {
		if msg := str(res, "error"); msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return nil
}
