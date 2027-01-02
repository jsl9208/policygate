package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func makeBundle(files map[string]string, withSecrets bool) Bundle {
	return Bundle{
		Schema:   1,
		Product:  "policygate",
		Version:  "test",
		Exported: time.Now().UTC(),
		Secrets:  withSecrets,
		Hash:     checksum(files),
		Files:    files,
	}
}

func TestBackupValidatesRuntimeSettingsWithSettingsRules(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{SecretsDir: st.SecretsDir, DataDir: st.DataDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	s := &Service{State: state, Version: "test"}

	for name, rtJSON := range map[string]string{
		"invalid_reload_cmd":  `{"gateway_reload_cmd":"sh -c evil"}`,
		"invalid_ctl_url":     `{"gateway_ctl_url":"javascript:alert(1)"}`,
		"both_socket_and_url": `{"gateway_ctl_socket":"/run/pg.sock","gateway_ctl_url":"http://192.0.2.10:8088"}`,
		"unknown_key":         `{"unexpected_key":"val"}`,
	} {
		t.Run(name, func(t *testing.T) {
			b := makeBundle(map[string]string{runtimeFile: rtJSON}, true)
			if _, err := s.validate(b); err == nil {
				t.Fatalf("expected invalid runtime_settings.json (%s) to be rejected", name)
			}
		})
	}
}

func TestBackupRestoreBlocksIncompatibleDriverDuringRemoteAccess(t *testing.T) {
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
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	drivers := &gwdriver.Manager{State: state}
	s := &Service{
		State:   state,
		Version: "test",
		Drivers: drivers,
		Begin:   func() (func(), bool) { return func() {}, true },
	}
	mux := http.NewServeMux()
	s.Register(mux)

	// Enable remote access draft on disk.
	draftPath := filepath.Join(st.SecretsDir, "remote-access", "draft.json")
	if err := os.MkdirAll(filepath.Dir(draftPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(draftPath, []byte(`{"enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}

	// Attempt to restore a bundle switching to legacy_ssh -> must fail with 409 RA_DRIVER_SWITCH_BLOCKED.
	b := makeBundle(map[string]string{
		runtimeFile: `{"gateway_driver":"legacy_ssh","deployment_mode":"pbr_router"}`,
	}, true)
	reqBody, _ := json.Marshal(api.M{"bundle": b, "restore_secrets": true, "preserve_auth": true})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup/restore", bytes.NewReader(reqBody)))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 RA_DRIVER_SWITCH_BLOCKED, got %d body=%s", w.Code, w.Body.String())
	}
	var resp api.M
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if api.S(api.Obj(resp["detail"]), "code") != "RA_DRIVER_SWITCH_BLOCKED" {
		t.Fatalf("unexpected 409 detail: %+v", resp)
	}

	// Direct restore call also returns ErrDriverSwitchBlocked.
	if _, err := s.restore(b, true, true); !errors.Is(err, ErrDriverSwitchBlocked) {
		t.Fatalf("expected ErrDriverSwitchBlocked, got %v", err)
	}
}

func TestBackupCustomEnvPathsAGHEnvAndKernelInvalidation(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	customDir := t.TempDir()
	customAGH := filepath.Join(customDir, "custom-agh.env")
	customUnifi := filepath.Join(customDir, "custom-unifi.env")

	aghContent := "AGH_URL=http://192.0.2.53:3000\nAGH_USERNAME=admin\nAGH_PASSWORD=agh-unit-pass\nAGH_TIMEOUT_SECONDS=8\n"
	unifiContent := "UNIFI_URL=https://192.0.2.1:8443\nUNIFI_API_KEY=unifi-unit-key\n"
	if err := store.AtomicWriteMode(customAGH, []byte(aghContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWriteMode(customUnifi, []byte(unifiContent), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Settings{
		SecretsDir:   st.SecretsDir,
		DataDir:      st.DataDir,
		AGHEnvPath:   customAGH,
		UnifiEnvPath: customUnifi,
		Runtime:      config.Runtime{DNSProvider: "auto"},
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	invalidated := 0
	s := &Service{
		State:            state,
		Version:          "test",
		InvalidateKernel: func() { invalidated++ },
		write:            store.AtomicWriteMode,
	}

	// 1. Public export must NOT include secrets/agh.env or secrets/unifi.env.
	pubBundle, err := s.export(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pubBundle.Files["secrets/agh.env"]; ok {
		t.Fatal("public export leaked secrets/agh.env")
	}

	// 2. Full export must read from custom AGHEnvPath & UnifiEnvPath and pass validation.
	secBundle, err := s.export(true)
	if err != nil {
		t.Fatal(err)
	}
	if secBundle.Files["secrets/agh.env"] != aghContent {
		t.Fatalf("exported agh.env mismatch: got %q", secBundle.Files["secrets/agh.env"])
	}
	if secBundle.Files["secrets/unifi.env"] != unifiContent {
		t.Fatalf("exported unifi.env mismatch: got %q", secBundle.Files["secrets/unifi.env"])
	}
	if _, err := s.validate(secBundle); err != nil {
		t.Fatalf("exported bundle failed validation: %v", err)
	}

	// Invalid AGH env values must be rejected.
	badAGH := makeBundle(map[string]string{
		"secrets/agh.env": "AGH_URL=ftp://192.0.2.53\nAGH_TIMEOUT_SECONDS=999\n",
	}, true)
	if _, err := s.validate(badAGH); err == nil {
		t.Fatal("expected invalid secrets/agh.env to fail validation")
	}

	// 3. Remove originals and restore -> must recreate at custom paths with 0600 perms and call InvalidateKernel.
	_ = os.Remove(customAGH)
	_ = os.Remove(customUnifi)
	if _, err := s.restore(secBundle, true, true); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if invalidated != 1 {
		t.Fatalf("expected InvalidateKernel to be called once, got %d", invalidated)
	}
	for path, want := range map[string]string{customAGH: aghContent, customUnifi: unifiContent} {
		stInfo, err := os.Stat(path)
		if err != nil {
			t.Fatalf("restored file missing at %s: %v", path, err)
		}
		if stInfo.Mode().Perm() != 0600 {
			t.Fatalf("expected 0600 permissions for %s, got %o", path, stInfo.Mode().Perm())
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("restored content mismatch at %s: got=%q err=%v", path, string(got), err)
		}
	}
}
