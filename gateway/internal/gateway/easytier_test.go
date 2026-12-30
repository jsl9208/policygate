package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateEasyTierSpecAndRenderTOML(t *testing.T) {
	spec := EasyTierApplySpec{
		Enabled:       true,
		NetworkName:   "home-mesh",
		NetworkSecret: `s"e\cret` + "\t" + `ok`,
		Hostname:      "gw-home-01",
		DHCP:          false,
		IPv4:          "198.51.100.10",
		Peers:         []string{"tcp://relay.example.test:11010", "udp://192.0.2.10:11010"},
		ProxyNetworks: []string{"192.0.2.5/24"},
		DevName:       "et0",
		Listeners:     []string{},
		MultiThread:   true,
		RPCPort:       15888,
	}
	// Tabs are control chars and must be rejected in secret.
	if err := ValidateEasyTierSpec(&spec); err == nil {
		t.Fatalf("expected control char in network_secret to fail validation")
	}

	spec.NetworkSecret = `sec"ret\123`
	if err := ValidateEasyTierSpec(&spec); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if spec.IPv4 != "198.51.100.10/24" {
		t.Fatalf("expected normalized IPv4 /24, got %q", spec.IPv4)
	}
	if len(spec.ProxyNetworks) != 1 || spec.ProxyNetworks[0] != "192.0.2.0/24" {
		t.Fatalf("expected masked CIDR 192.0.2.0/24, got %v", spec.ProxyNetworks)
	}

	toml := renderEasyTierTOML(spec)
	if !strings.Contains(toml, `rpc_portal = "127.0.0.1:15888"`) {
		t.Fatalf("expected loopback rpc_portal in TOML:\n%s", toml)
	}
	if !strings.Contains(toml, `listeners = []`) {
		t.Fatalf("expected explicit empty listeners in TOML:\n%s", toml)
	}
	if !strings.Contains(toml, `network_secret = "sec\"ret\\123"`) {
		t.Fatalf("expected properly escaped network_secret in TOML:\n%s", toml)
	}
	if extracted := extractSecretFromTOML([]byte(toml)); extracted != spec.NetworkSecret {
		t.Fatalf("extractSecretFromTOML got %q, want %q", extracted, spec.NetworkSecret)
	}

	// Reject /0 default route in proxy_networks, invalid schemes, short secrets, blank IPv4 with DHCP disabled, and bad ports.
	for _, tc := range []struct {
		name   string
		mutate func(*EasyTierApplySpec)
	}{
		{"default_route_cidr", func(s *EasyTierApplySpec) { s.ProxyNetworks = []string{"0.0.0.0/0"} }},
		{"bad_peer_scheme", func(s *EasyTierApplySpec) { s.Peers = []string{"http://relay.example.test:80"} }},
		{"bad_rpc_port", func(s *EasyTierApplySpec) { s.RPCPort = 80 }},
		{"bad_dev_name", func(s *EasyTierApplySpec) { s.DevName = "et0;rm -rf /" }},
		{"empty_network_enabled", func(s *EasyTierApplySpec) { s.NetworkName = "" }},
		{"short_network_secret", func(s *EasyTierApplySpec) { s.NetworkSecret = "abc" }},
		{"dhcp_disabled_blank_ipv4", func(s *EasyTierApplySpec) { s.DHCP = false; s.IPv4 = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := spec
			tc.mutate(&cp)
			if err := ValidateEasyTierSpec(&cp); err == nil {
				t.Fatalf("expected %s to fail validation", tc.name)
			}
		})
	}

	// Renderer must preserve explicit dhcp=false rather than silently switching to dhcp=true.
	noDHCP := spec
	noDHCP.DHCP = false
	noDHCP.IPv4 = ""
	renderedNoDHCP := renderEasyTierTOML(noDHCP)
	if !strings.Contains(renderedNoDHCP, "dhcp = false\n") || strings.Contains(renderedNoDHCP, "dhcp = true") {
		t.Fatalf("renderer must preserve dhcp = false, got:\n%s", renderedNoDHCP)
	}
}

func TestEasyTierManagerLifecycleAndRedaction(t *testing.T) {
	dir := t.TempDir()
	fakeCore := filepath.Join(dir, "easytier-core")
	fakeCLI := filepath.Join(dir, "easytier-cli")
	argsRecord := filepath.Join(dir, "argv.txt")

	coreScript := `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "easytier-core 2.6.0"
  exit 0
fi
printf '%s\n' "$@" > "` + argsRecord + `"
echo "starting with secret=top-secret-et-key" >&2
trap 'exit 0' TERM INT
while true; do
  sleep 1
done
`
	cliScript := `#!/bin/sh
if [ "$4" = "peer" ] || [ "$5" = "peer" ]; then
  cat <<'JSON'
[
  {"ipv4":"198.51.100.1/24","hostname":"gw-home","cost":"Local","lat_ms":"","loss_rate":"","tunnel_proto":"","nat_type":"OpenInternet","version":"2.6.0"},
  {"ipv4":"198.51.100.2","hostname":"laptop-01","cost":"p2p","lat_ms":"8.42","loss_rate":"0.0%","tunnel_proto":"udp","nat_type":"Restricted","version":"2.6.0"}
]
JSON
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeCore, []byte(coreScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeCLI, []byte(cliScript), 0o755); err != nil {
		t.Fatal(err)
	}

	logs := NewLogBuffer(200, "ctl-token")
	cfg := Config{
		ConfigPath:       filepath.Join(dir, "config.json"),
		EasyTierBin:      fakeCore,
		EasyTierCLIBin:   fakeCLI,
		StopGraceTimeout: 2 * time.Second,
	}
	mgr := NewEasyTierManager(cfg, logs)
	mgr.stabilityWait = 120 * time.Millisecond

	spec := EasyTierApplySpec{
		Enabled:       true,
		NetworkName:   "home-mesh",
		NetworkSecret: "top-secret-et-key",
		Hostname:      "gw-home",
		DHCP:          true,
		Peers:         []string{"tcp://relay.example.test:11010"},
		ProxyNetworks: []string{"192.0.2.0/24"},
		DevName:       "et0",
		RPCPort:       15888,
	}

	// Missing TUN should fail with ET_TUN_UNAVAILABLE.
	mgr.tunProbeFn = func() bool { return false }
	if _, err := mgr.Apply(context.Background(), spec); err == nil {
		t.Fatalf("expected ET_TUN_UNAVAILABLE when /dev/net/tun is unavailable")
	} else {
		var etErr *EasyTierError
		if !errors.As(err, &etErr) || etErr.Code != "ET_TUN_UNAVAILABLE" {
			t.Fatalf("expected ET_TUN_UNAVAILABLE, got %v", err)
		}
	}

	// Enable TUN probe and apply.
	mgr.tunProbeFn = func() bool { return true }
	snap, err := mgr.Apply(context.Background(), spec)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !snap.Running || snap.PID <= 0 || !snap.Installed || !snap.CLIInstalled {
		t.Fatalf("expected running easytier snapshot, got %+v", snap)
	}
	if snap.Version != "easytier-core 2.6.0" {
		t.Fatalf("unexpected version %q", snap.Version)
	}
	if snap.VirtualIP != "198.51.100.1/24" || snap.PeerCount != 1 || len(snap.Peers) != 1 {
		t.Fatalf("expected parsed CLI virtual IP and 1 remote peer, got vip=%q peers=%+v", snap.VirtualIP, snap.Peers)
	}
	if snap.Peers[0].Hostname != "laptop-01" || snap.Peers[0].LatencyMs != "8.42" {
		t.Fatalf("unexpected peer summary: %+v", snap.Peers[0])
	}

	// Verify TOML file is 0600 and argv does NOT contain the secret.
	st, err := os.Stat(cfg.EasyTierConfigPath())
	if err != nil {
		t.Fatalf("missing easytier toml: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 perms on toml, got %o", perm)
	}
	argvRaw, err := os.ReadFile(argsRecord)
	if err != nil {
		t.Fatalf("missing argv record: %v", err)
	}
	if strings.Contains(string(argvRaw), "top-secret-et-key") {
		t.Fatalf("network_secret leaked into process argv: %s", string(argvRaw))
	}

	// Rotating sing-box secrets must NOT clear EasyTier secret redaction.
	logs.rotateSecrets("singbox-secret-new", "singbox-secret-old")
	if redacted := logs.Redact("leaked top-secret-et-key here"); strings.Contains(redacted, "top-secret-et-key") {
		t.Fatalf("expected EasyTier secret to remain redacted after sing-box rotateSecrets, got %q", redacted)
	}

	// Shutdown keeps config on disk so StartIfEnabled can resume on reboot.
	mgr.Shutdown(context.Background())
	if _, err := os.Stat(cfg.EasyTierConfigPath()); err != nil {
		t.Fatalf("expected Shutdown to keep persisted toml: %v", err)
	}

	// Simulate fresh boot via Initialize + StartIfEnabled.
	logs2 := NewLogBuffer(200)
	mgr2 := NewEasyTierManager(cfg, logs2)
	mgr2.tunProbeFn = func() bool { return true }
	mgr2.Initialize()
	if redacted := logs2.Redact("boot top-secret-et-key"); strings.Contains(redacted, "top-secret-et-key") {
		t.Fatalf("expected Initialize to restore secret redaction, got %q", redacted)
	}
	mgr2.StartIfEnabled()
	st2 := mgr2.Status(context.Background(), false)
	if !st2.Running {
		t.Fatalf("expected StartIfEnabled to launch easytier-core, got %+v", st2)
	}

	// Stop removes secret-bearing TOML file.
	stopped, err := mgr2.Stop(context.Background())
	if err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if stopped.Running || stopped.Enabled {
		t.Fatalf("expected stopped snapshot, got %+v", stopped)
	}
	if _, err := os.Stat(cfg.EasyTierConfigPath()); !os.IsNotExist(err) {
		t.Fatalf("expected Stop to remove .easytier.toml, err=%v", err)
	}
}

func TestEasyTierSecretRotationMetaRollbackCleanupAndShutdownRace(t *testing.T) {
	dir := t.TempDir()
	fakeCore := filepath.Join(dir, "easytier-core")
	coreScript := `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "easytier-core 2.6.0"
  exit 0
fi
trap 'echo "shutdown-bye old-secret-alpha-99" >&2; exit 0' TERM INT
while true; do
  sleep 1
done
`
	if err := os.WriteFile(fakeCore, []byte(coreScript), 0o755); err != nil {
		t.Fatal(err)
	}

	logs := NewLogBuffer(200)
	cfg := Config{
		ConfigPath:       filepath.Join(dir, "config.json"),
		EasyTierBin:      fakeCore,
		StopGraceTimeout: 2 * time.Second,
	}
	mgr := NewEasyTierManager(cfg, logs)
	mgr.tunProbeFn = func() bool { return true }
	mgr.stabilityWait = 80 * time.Millisecond

	spec1 := EasyTierApplySpec{
		Enabled:       true,
		NetworkName:   "mesh-a",
		NetworkSecret: "old-secret-alpha-99",
		DHCP:          true,
		RPCPort:       15888,
	}
	if _, err := mgr.Apply(context.Background(), spec1); err != nil {
		t.Fatalf("initial Apply failed: %v", err)
	}

	// Rotate to a new secret: old child logs old secret on SIGTERM; it must remain redacted.
	spec2 := spec1
	spec2.NetworkSecret = "new-secret-beta-88"
	if _, err := mgr.Apply(context.Background(), spec2); err != nil {
		t.Fatalf("rotation Apply failed: %v", err)
	}
	for _, entry := range logs.Query("all", "", 200) {
		if strings.Contains(entry.Message, "old-secret-alpha-99") {
			t.Fatalf("old secret leaked during shutdown rotation: %q", entry.Message)
		}
	}

	// Metadata write failure must roll back .easytier.toml to previous content.
	prevTOML, err := os.ReadFile(cfg.EasyTierConfigPath())
	if err != nil {
		t.Fatalf("read prev toml: %v", err)
	}
	if err := os.Remove(cfg.EasyTierMetaPath()); err != nil {
		t.Fatalf("remove meta: %v", err)
	}
	if err := os.Mkdir(cfg.EasyTierMetaPath(), 0o700); err != nil {
		t.Fatalf("block meta path with dir: %v", err)
	}
	spec3 := spec2
	spec3.NetworkName = "mesh-rollback"
	spec3.NetworkSecret = "rollback-secret-77"
	if _, err := mgr.Apply(context.Background(), spec3); err == nil {
		t.Fatalf("expected ET_WRITE_FAILED when meta path is blocked")
	}
	afterTOML, err := os.ReadFile(cfg.EasyTierConfigPath())
	if err != nil {
		t.Fatalf("read rolled back toml: %v", err)
	}
	if string(afterTOML) != string(prevTOML) {
		t.Fatalf("expected .easytier.toml rollback on meta write failure")
	}
	_ = os.Remove(cfg.EasyTierMetaPath())

	// Supervisor.BeginShutdown must block StartIfEnabled on EasyTier.
	mgr.Shutdown(context.Background())
	sup := NewSupervisor(cfg, logs, NewDataplaneHook("", logs))
	sup.easytier.tunProbeFn = func() bool { return true }
	sup.easytier.Initialize()
	sup.BeginShutdown()
	sup.easytier.StartIfEnabled()
	if st := sup.easytier.Status(context.Background(), false); st.Running {
		t.Fatalf("expected BeginShutdown to prevent StartIfEnabled launch")
	}

	// Stop must surface ET_CLEANUP_FAILED when removing .easytier.toml fails.
	dir2 := t.TempDir()
	cfg2 := Config{ConfigPath: filepath.Join(dir2, "config.json"), StopGraceTimeout: time.Second}
	if err := os.MkdirAll(filepath.Join(cfg2.EasyTierConfigPath(), "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	mgr3 := NewEasyTierManager(cfg2, NewLogBuffer(50))
	if _, err := mgr3.Stop(context.Background()); err == nil {
		t.Fatalf("expected ET_CLEANUP_FAILED when .easytier.toml removal fails")
	} else {
		var etErr *EasyTierError
		if !errors.As(err, &etErr) || etErr.Code != "ET_CLEANUP_FAILED" {
			t.Fatalf("expected ET_CLEANUP_FAILED, got %v", err)
		}
	}
}

func TestEasyTierEndpointsRequireUDS(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		ConfigPath:      filepath.Join(dir, "config.json"),
		BootstrapConfig: filepath.Join(dir, "bootstrap.json"),
		SingBoxBin:      "/bin/true",
		Token:           "test-ctl-token",
		EasyTierBin:     filepath.Join(dir, "nonexistent-easytier-core"),
	}
	logs := NewLogBuffer(50)
	sup := NewSupervisor(cfg, logs, NewDataplaneHook("", logs))
	srv := NewServer(cfg, sup, logs, NewDataplaneHook("", logs), "test")

	// HTTP transport must be rejected with 403 ET_UDS_ONLY.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{"GET", "/v1/easytier/status", ""},
		{"POST", "/v1/easytier/apply", `{"enabled":false}`},
		{"POST", "/v1/easytier/stop", `{}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Authorization", "Bearer test-ctl-token")
		rr := httptest.NewRecorder()
		srv.Handler(transportHTTP).ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s %s over HTTP: got %d, want 403", tc.method, tc.path, rr.Code)
		}
		var doc map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &doc)
		if doc["error_code"] != "ET_UDS_ONLY" {
			t.Fatalf("%s %s over HTTP: expected ET_UDS_ONLY, got %+v", tc.method, tc.path, doc)
		}
	}

	// UDS status must return 200 with installed=false.
	req := httptest.NewRequest("GET", "/v1/easytier/status", nil)
	req.Header.Set("Authorization", "Bearer test-ctl-token")
	rr := httptest.NewRecorder()
	srv.Handler(transportUDS).ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /v1/easytier/status over UDS: got %d, want 200 (%s)", rr.Code, rr.Body.String())
	}
	var snap EasyTierStatusSnapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !snap.OK || snap.Installed {
		t.Fatalf("expected ok=true installed=false, got %+v", snap)
	}
}
