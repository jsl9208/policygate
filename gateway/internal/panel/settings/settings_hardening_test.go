package settings

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func newSettingsFixture(t *testing.T) (*Service, *http.ServeMux) {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		SecretsDir: st.SecretsDir,
		DataDir:    st.DataDir,
		Runtime: config.Runtime{
			DeploymentMode:   "pbr_router",
			GatewayDriver:    "native_agent",
			DNSProvider:      "auto",
			GatewayCtlSocket: "/run/policygate/gateway.sock",
		},
	}
	state := &api.State{
		PolicyStore: st,
		Config:      cfg,
		Settings:    config.NewRuntimeSettingsStore(cfg, st),
	}
	svc := &Service{Manager: &gwdriver.Manager{State: state}}
	mux := http.NewServeMux()
	svc.Register(mux)
	return svc, mux
}

func TestGatewayCtlURLSocketMutualExclusionAndTokenReset(t *testing.T) {
	svc, mux := newSettingsFixture(t)

	// Save initial UDS socket + token.
	put := func(body api.M) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(raw)))
		return w
	}

	if w := put(api.M{
		"gateway_ctl_socket": "/run/policygate/custom.sock",
		"gateway_ctl_token":  "old-uds-token-1234",
	}); w.Code != http.StatusOK {
		t.Fatalf("initial UDS save failed: %d %s", w.Code, w.Body.String())
	}
	rt := svc.Runtime()
	if rt.GatewayCtlSocket != "/run/policygate/custom.sock" || rt.GatewayCtlURL != "" || rt.GatewayCtlToken != "old-uds-token-1234" {
		t.Fatalf("unexpected initial runtime: %+v", rt)
	}

	// Setting both non-empty gateway_ctl_url and gateway_ctl_socket in one request must be rejected (400).
	if w := put(api.M{
		"gateway_ctl_socket": "/run/policygate/custom.sock",
		"gateway_ctl_url":    "http://192.0.2.10:8088",
	}); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when both socket and url are non-empty, got %d %s", w.Code, w.Body.String())
	}

	// Switching to HTTP gateway_ctl_url without explicitly passing gateway_ctl_socket=""
	// must automatically clear stale gateway_ctl_socket AND reset old gateway_ctl_token.
	if w := put(api.M{
		"gateway_ctl_url": "http://192.0.2.10:8088",
	}); w.Code != http.StatusOK {
		t.Fatalf("switch to gateway_ctl_url failed: %d %s", w.Code, w.Body.String())
	}
	rt = svc.Runtime()
	if rt.GatewayCtlURL != "http://192.0.2.10:8088" {
		t.Fatalf("expected gateway_ctl_url updated, got %q", rt.GatewayCtlURL)
	}
	if rt.GatewayCtlSocket != "" {
		t.Fatalf("expected stale gateway_ctl_socket cleared, got %q", rt.GatewayCtlSocket)
	}
	if rt.GatewayCtlToken != "" {
		t.Fatalf("expected old gateway_ctl_token reset when switching UDS -> HTTP URL, got %q", rt.GatewayCtlToken)
	}

	// Switching back to UDS with a new token clears gateway_ctl_url and saves new token.
	if w := put(api.M{
		"gateway_ctl_socket": "/run/policygate/new.sock",
		"gateway_ctl_token":  "new-uds-token-5678",
	}); w.Code != http.StatusOK {
		t.Fatalf("switch back to UDS failed: %d %s", w.Code, w.Body.String())
	}
	rt = svc.Runtime()
	if rt.GatewayCtlSocket != "/run/policygate/new.sock" || rt.GatewayCtlURL != "" || rt.GatewayCtlToken != "new-uds-token-5678" {
		t.Fatalf("unexpected runtime after switch back to UDS: %+v", rt)
	}

	// Enable remote access draft: switching to HTTP URL must now be blocked with 409 RA_DRIVER_SWITCH_BLOCKED!
	draftPath := filepath.Join(svc.SecretsDir, "remote-access", "draft.json")
	if err := os.MkdirAll(filepath.Dir(draftPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(draftPath, []byte(`{"enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	w := put(api.M{"gateway_ctl_url": "http://192.0.2.10:8088"})
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 RA_DRIVER_SWITCH_BLOCKED when switching to HTTP URL while RA enabled, got %d %s", w.Code, w.Body.String())
	}
	var errResp api.M
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
		t.Fatal(err)
	}
	if api.S(api.Obj(errResp["detail"]), "code") != "RA_DRIVER_SWITCH_BLOCKED" {
		t.Fatalf("expected RA_DRIVER_SWITCH_BLOCKED detail code, got %+v", errResp)
	}
}

func TestValidatePanelDataRejectsInvalidRuntimeSettings(t *testing.T) {
	svc, _ := newSettingsFixture(t)
	cases := []struct {
		name string
		data api.M
	}{
		{"unknown_key", api.M{"unknown_field": "x"}},
		{"bad_driver", api.M{"gateway_driver": "bogus"}},
		{"bad_reload_cmd", api.M{"gateway_reload_cmd": "rm -rf /"}},
		{"bad_ctl_url", api.M{"gateway_ctl_url": "ftp://192.0.2.10:21"}},
		{"both_socket_and_url", api.M{"gateway_ctl_socket": "/run/pg.sock", "gateway_ctl_url": "http://192.0.2.10:8088"}},
		{"relative_socket", api.M{"gateway_ctl_socket": "relative/gateway.sock"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, fail := ValidatePanelData(svc.Config, svc.Settings, tc.data); fail == nil {
				t.Fatalf("expected ValidatePanelData to reject %s", tc.name)
			}
		})
	}
	if _, fail := ValidatePanelData(svc.Config, svc.Settings, api.M{
		"deployment_mode": "pbr_router",
		"gateway_driver":  "native_agent",
		"setup_completed": true,
	}); fail != nil {
		t.Fatalf("expected valid panel data to pass, got %+v", fail)
	}
}
