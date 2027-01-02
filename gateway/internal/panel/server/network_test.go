package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestNetworkStatusIsolation(t *testing.T) {
	t.Setenv("GATEWAY_LAN_IP", "192.168.1.37")
	for _, mode := range []string{"aio", "split", "split-save", "split-restart", "legacy_ssh", "unreachable"} {
		t.Run(mode, func(t *testing.T) {
			st, err := store.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "unit-admin", Embedded: mode == "aio", Runtime: config.Runtime{GatewayDriver: "native_agent", DeploymentMode: "pbr_router", DNSProvider: "auto", GatewayCtlToken: "unit-control"}}
			var core *gateway.Server
			var calls atomic.Int32
			switch mode {
			case "aio":
				g := gateway.Config{LANIface: "eth1", NetworkMode: "pbr_return"}
				core = gateway.NewServer(g, gateway.NewSupervisor(g, nil, nil), nil, nil, "unit")
			case "legacy_ssh":
				cfg.Runtime.GatewayDriver = mode
			default:
				dir, err := os.MkdirTemp("/tmp", "pg-net-")
				if err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(dir)
				cfg.Runtime.GatewayCtlSocket = dir + "/ctl.sock"
				ln, err := net.Listen("unix", cfg.Runtime.GatewayCtlSocket)
				if err != nil {
					t.Fatal(err)
				}
				srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/v1/info" {
						http.NotFound(w, r)
						return
					}
					calls.Add(1)
					if mode == "unreachable" {
						w.WriteHeader(503)
						return
					}
					json.NewEncoder(w).Encode(api.M{"singbox": api.M{"version": "1.14.2"}, "network_topology": api.M{"lan_ip": "192.168.1.37", "lan_iface": "eth1"}})
				})}
				go srv.Serve(ln)
				defer srv.Close()
			}
			settings := config.NewRuntimeSettingsStore(cfg, st)
			h, err := Open(cfg, st, settings, core)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if h != nil {
					h.Close()
				}
			}()
			get := func(path string, admin bool) string {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("GET", path, nil)
				if admin {
					r.Header.Set("X-Admin-Token", cfg.AdminToken)
				}
				h.ServeHTTP(w, r)
				want := 200
				if !admin && (path == "/api/status" || path == "/api/setup/status") {
					want = 401
				}
				if w.Code != want {
					t.Fatalf("%s returned %d", path, w.Code)
				}
				return w.Body.String()
			}
			body := get("/api/status", true)
			var data api.M
			if json.Unmarshal([]byte(body), &data) != nil {
				t.Fatal("invalid status")
			}
			n := api.Obj(data["gateway_network"])
			if mode == "aio" || strings.HasPrefix(mode, "split") {
				if n["lan_ip"] != "192.168.1.37" || n["lan_iface"] != "eth1" {
					t.Fatalf("network %v", n)
				}
			} else if _, ok := data["gateway_network"]; ok {
				t.Fatal("unexpected network")
			}
			for _, path := range []string{"/health", "/api/setup/status", "/api/auth/status", "/api/status", "/api/features"} {
				b := get(path, path == "/api/features")
				if strings.Contains(b, "gateway_network") || strings.Contains(b, "192.168.1.37") {
					t.Fatal(path)
				}
			}
			if mode == "split-save" || mode == "split-restart" {
				var cache api.M
				if err := store.ReadJSON(st.DataDir, "cache/gateway_kernel.json", &cache); err != nil || calls.Load() != 1 {
					t.Fatalf("expected warm cache: %v, calls=%d", err, calls.Load())
				}
				if mode == "split-save" {
					if err := settings.SavePanelData(api.M{"delay_test_url": "https://example.org"}); err != nil {
						t.Fatal(err)
					}
				} else {
					h.Close()
					h, err = Open(cfg, st, config.NewRuntimeSettingsStore(cfg, st), core)
					if err != nil {
						t.Fatal(err)
					}
				}
				var status api.M
				if json.Unmarshal([]byte(get("/api/status", true)), &status) != nil || api.Obj(status["gateway_network"])["lan_ip"] != "192.168.1.37" || calls.Load() != 2 {
					t.Fatalf("network %v, calls=%d", status["gateway_network"], calls.Load())
				}
			}
			if mode == "split" {
				if err := os.Remove(cfg.Runtime.GatewayCtlSocket); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(get("/api/status", true), "gateway_network") {
					t.Fatal("stale network after socket removal")
				}
			}
			if mode == "split" && calls.Load() != 1 {
				t.Fatal(calls.Load())
			}
		})
	}
}

func TestEmbeddedSafetyAndReadiness(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "1")
	t.Setenv("GATEWAY_BUILTIN_DNS_LISTEN", "127.0.0.1:0")
	t.Setenv("GATEWAY_BUILTIN_DNS_REWRITES_PATH", st.DataDir+"/rewrites.json")
	t.Setenv("GATEWAY_BUILTIN_DNS_UPSTREAMS_PATH", st.DataDir+"/upstreams.json")
	t.Setenv("GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS", "192.0.2.4:53")
	t.Setenv("GATEWAY_CONFIG_PATH", st.DataDir+"/nonexistent")
	t.Setenv("GATEWAY_BOOTSTRAP_CONFIG", st.DataDir+"/missing")
	t.Setenv("GATEWAY_NETWORK_MODE", "side_router")
	t.Setenv("GATEWAY_CTL_SOCKET", "")
	t.Setenv("GATEWAY_CTL_LISTEN", "")
	g := gateway.LoadConfig()
	g.SingBoxBin = st.DataDir + "/sing-box"
	g.DataplaneScript = ""
	g.LKGEnvFallback = true
	g.LKGEnvMissingFields = []string{"GATEWAY_LAN_IFACE"}
	g.LKGEnvSavedAt = "2027-01-01T00:00:00Z"
	core, err := gateway.StartEmbedded(context.Background(), g)
	if err != nil {
		t.Fatal(err)
	}
	defer core.StopEmbedded()
	cfg := config.Settings{AdminToken: "admin-unit", DataDir: st.DataDir, SecretsDir: st.SecretsDir, Embedded: true, Runtime: config.Runtime{GatewayDriver: "native_agent", DeploymentMode: "side_router", DNSProvider: "builtin"}}
	panel, err := Open(cfg, st, config.NewRuntimeSettingsStore(cfg, st), core)
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/health", 200}, {"/health?ready=1", 503}, {"/api/status", 200},
		{"/api/settings/gateway/test", 200}, {"/api/settings/gateway/overlay/detect", 200},
	} {
		method := "GET"
		if strings.Contains(tc.path, "settings") {
			method = "POST"
		}
		r := httptest.NewRequest(method, tc.path, strings.NewReader(`{"gateway_driver":"native_agent"}`))
		r.Header.Set("X-Admin-Token", cfg.AdminToken)
		w := httptest.NewRecorder()
		panel.ServeHTTP(w, r)
		var res api.M
		if w.Code != tc.code || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatal(tc, w.Code, w.Body)
		}
		if strings.HasPrefix(tc.path, "/health") {
			continue
		}
		safety := api.Obj(res["gateway_safety"])
		if len(safety) != 8 || safety["escape_hatch"] != true || safety["escape_hatch_kind"] != "config" || safety["lkg_env_fallback"] != true || safety["lkg_env_saved_at"] != g.LKGEnvSavedAt || api.S(safety, "escape_hatch_reason") == "" || api.S(safety, "escape_hatch_since") == "" || api.Strings(safety["escape_hatch_upstreams"])[0] != "192.0.2.4:53" {
			t.Fatal(tc, w.Body)
		}
		if method == "POST" {
			health := api.Obj(res["health"])
			if res["ok"] != true || health["ok"] != false || health["dns_running"] != true || health["status"] != "escape_hatch" || health["lkg_env_fallback"] != true || health["escape_hatch"] != true {
				t.Fatal(tc, w.Body)
			}
		}
	}
}
