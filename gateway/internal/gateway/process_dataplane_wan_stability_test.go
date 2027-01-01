package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestStartStopEmbeddedUnwindsSSEAndRemovesUDSSocket(t *testing.T) {
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "pg-emb-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ctl.sock")

	fakeBin := writeFakeSingBox(t, dir)
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{}`, 0o600)

	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "false")
	t.Setenv("GATEWAY_CTL_SOCKET", sockPath)

	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	cfg := Config{
		SingBoxBin:       fakeBin,
		ConfigPath:       cfgPath,
		BootstrapConfig:  "../../bootstrap-config.json",
		SocketPath:       sockPath,
		Token:            "test-embedded-token",
		NetworkMode:      "none",
		ProxyEngine:      "tproxy",
		StopGraceTimeout: time.Second,
		StabilityWindow:  20 * time.Millisecond,
		ProbeInterval:    10 * time.Millisecond,
	}

	srv, err := StartEmbedded(parentCtx, cfg)
	if err != nil {
		t.Fatalf("StartEmbedded failed: %v", err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			srv.StopEmbedded()
		}
	})

	waitUntil(t, func() bool { return srv.supervisor.CurrentPID() > 0 })
	if _, err := os.Stat(sockPath); err != nil {
		t.Fatalf("expected UDS socket at %s: %v", sockPath, err)
	}

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://gateway-ctl.local/v1/logs?stream=sse", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-embedded-token")
	resp, err := udsClient.Do(req)
	if err != nil {
		t.Fatalf("SSE request over UDS failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for SSE stream, got %d", resp.StatusCode)
	}

	sseDone := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(io.Discard, resp.Body)
		sseDone <- copyErr
	}()

	stopStart := time.Now()
	srv.StopEmbedded()
	stopped = true
	stopElapsed := time.Since(stopStart)

	if stopElapsed > 3*time.Second {
		t.Fatalf("StopEmbedded took too long (%v); SSE/lifecycle likely blocked shutdown", stopElapsed)
	}
	select {
	case copyErr := <-sseDone:
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			t.Fatalf("unexpected SSE close error: %v", copyErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SSE client did not receive EOF promptly after StopEmbedded")
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected UDS socket %s to be removed on StopEmbedded, stat err=%v", sockPath, err)
	}
	if pid := srv.supervisor.CurrentPID(); pid != 0 {
		t.Fatalf("expected sing-box PID 0 after StopEmbedded, got %d", pid)
	}
}

func TestStartEmbeddedParentContextCancelTriggersShutdown(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeSingBox(t, dir)
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{}`, 0o600)

	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "false")
	t.Setenv("GATEWAY_CTL_SOCKET", "")

	parentCtx, parentCancel := context.WithCancel(context.Background())
	cfg := Config{
		SingBoxBin:       fakeBin,
		ConfigPath:       cfgPath,
		BootstrapConfig:  "../../bootstrap-config.json",
		SocketPath:       filepath.Join(dir, "unused.sock"),
		Token:            "test-embedded-ctx-token",
		NetworkMode:      "none",
		ProxyEngine:      "tproxy",
		StopGraceTimeout: time.Second,
		StabilityWindow:  20 * time.Millisecond,
		ProbeInterval:    10 * time.Millisecond,
	}

	srv, err := StartEmbedded(parentCtx, cfg)
	if err != nil {
		t.Fatalf("StartEmbedded failed: %v", err)
	}
	t.Cleanup(srv.StopEmbedded)

	if srv.supervisor.IsShuttingDown() {
		t.Fatal("supervisor should not be shutting down right after StartEmbedded")
	}
	parentCancel()
	waitUntil(t, func() bool { return srv.supervisor.IsShuttingDown() })
}

func TestSupervisorOversizedLogLineDoesNotDeadlockAndCapturesOutput(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "oversized-sing-box")
	// Emit a >600 KiB single line without newline, followed by a trailing marker line on stdout
	// and an error marker line on stderr, then exit cleanly.
	script := `#!/bin/sh
cmd="$1"
shift || true
case "$cmd" in
  version)
    echo "sing-box version 1.12.25"
    echo "Tags: with_quic,with_clash_api"
    exit 0
    ;;
  check)
    exit 0
    ;;
  run)
    awk 'BEGIN {
      chunk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      for (i = 0; i < 10000; i++) printf "%s", chunk
      printf "\n"
      print "INFO trailing-line-after-oversized"
    }'
    echo "FATAL stderr-marker-after-oversized" >&2
    exit 0
    ;;
esac
exit 0
`
	writeTestFile(t, bin, script, 0o755)
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{}`, 0o600)

	logs := NewLogBuffer(200)
	cfg := Config{
		SingBoxBin:       bin,
		ConfigPath:       cfgPath,
		BootstrapConfig:  "../../bootstrap-config.json",
		NetworkMode:      "none",
		ProxyEngine:      "tproxy",
		StopGraceTimeout: time.Second,
		StabilityWindow:  20 * time.Millisecond,
		ProbeInterval:    10 * time.Millisecond,
	}
	sup := NewSupervisor(cfg, logs, NewDataplaneHook("", logs))
	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	t.Cleanup(func() { sup.Shutdown(context.Background()) })

	// Prevent auto-restart from respawning after the one-shot script exits.
	sup.setManagedPause(true)
	if err := sup.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Wait for child to finish and watchChild to drain streamWg completely.
	waitUntil(t, func() bool { return sup.CurrentPID() == 0 })

	entries := logs.Query("singbox", "", 100)
	var sawTruncated, sawTrailing, sawStderrError bool
	for _, entry := range entries {
		if strings.Contains(entry.Message, "[truncated]") && strings.Contains(entry.Message, "AAAA") {
			sawTruncated = true
		}
		if strings.Contains(entry.Message, "trailing-line-after-oversized") {
			sawTrailing = true
		}
		if strings.Contains(entry.Message, "stderr-marker-after-oversized") && entry.Level == "error" {
			sawStderrError = true
		}
	}
	if !sawTruncated {
		t.Fatalf("expected truncated oversized log line in buffer, got %d entries", len(entries))
	}
	if !sawTrailing {
		t.Fatalf("expected trailing stdout line after oversized line to be captured, got %d entries", len(entries))
	}
	if !sawStderrError {
		t.Fatalf("expected stderr FATAL marker escalated to level=error, got %+v", entries)
	}
}

func TestApplyCommitMetadataFailureWithoutLKGStopsUncommittedChild(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeSingBox(t, dir)
	cfgPath := filepath.Join(dir, "config.json")

	// Start with no config.json (bootstrap-only) so ApplyConfig has no LKG backup.
	bootstrapPath := filepath.Join(dir, "bootstrap.json")
	writeTestFile(t, bootstrapPath, `{}`, 0o600)

	logs := NewLogBuffer(200)
	cfg := Config{
		SingBoxBin:       fakeBin,
		ConfigPath:       cfgPath,
		BootstrapConfig:  bootstrapPath,
		NetworkMode:      "none",
		ProxyEngine:      "tproxy",
		StopGraceTimeout: time.Second,
		StabilityWindow:  20 * time.Millisecond,
		ProbeInterval:    10 * time.Millisecond,
		VerifyTimeout:    time.Second,
	}
	sup := NewSupervisor(cfg, logs, NewDataplaneHook("", logs))
	ctx := context.Background()
	if err := sup.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() { sup.Shutdown(ctx) })
	waitUntil(t, func() bool { return sup.CurrentPID() > 0 })

	// Force writeGenerationMeta to fail on both candidate commit and rollback by placing a non-empty directory at GenerationMetaPath.
	if err := os.MkdirAll(cfg.GenerationMetaPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(cfg.GenerationMetaPath(), "blocker"), "blocked", 0o600)

	res, code := sup.ApplyConfigWithOptions(ctx, ApplyRequest{
		ConfigJSON: `{"log":{"level":"info"}}`,
		CommitSHA:  "abc1234",
		Generation: "gen-fail-meta",
	}, time.Second)
	if code != 500 || res.Applied || res.RolledBack {
		t.Fatalf("expected 500 applied=false rolled_back=false, got code=%d res=%+v", code, res)
	}
	if res.PID != 0 || sup.CurrentPID() != 0 {
		t.Fatalf("expected uncommitted sing-box child to be stopped (pid=0), got res.PID=%d current=%d", res.PID, sup.CurrentPID())
	}

	// Ensure deferred managed pause release does NOT auto-restart the uncommitted child.
	time.Sleep(350 * time.Millisecond)
	if pid := sup.CurrentPID(); pid != 0 {
		t.Fatalf("uncommitted sing-box child was auto-restarted with pid=%d", pid)
	}
	if snap := sup.HealthSnapshot(ctx); snap["status"] == "ready" {
		t.Fatalf("expected health status not ready after failed commit without rollback, got %+v", snap)
	}
}

func TestReloadIgnoresCallerContextCancelAfterEnteringCriticalSection(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeSingBox(t, dir)

	var ready atomic.Bool
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" && ready.Load() {
			_, _ = w.Write([]byte(`{"version":"1.12.25"}`))
			return
		}
		http.Error(w, "warming up", http.StatusServiceUnavailable)
	}))
	t.Cleanup(clashSrv.Close)
	ready.Store(true)

	clashAddr := strings.TrimPrefix(clashSrv.URL, "http://")
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, fmt.Sprintf(`{"experimental":{"clash_api":{"external_controller":%q}}}`, clashAddr), 0o600)

	logs := NewLogBuffer(200)
	cfg := Config{
		SingBoxBin:       fakeBin,
		ConfigPath:       cfgPath,
		BootstrapConfig:  "../../bootstrap-config.json",
		NetworkMode:      "none",
		ProxyEngine:      "tproxy",
		StopGraceTimeout: time.Second,
		StabilityWindow:  120 * time.Millisecond,
		ProbeInterval:    20 * time.Millisecond,
		VerifyTimeout:    2 * time.Second,
	}
	sup := NewSupervisor(cfg, logs, NewDataplaneHook("", logs))
	bgCtx := context.Background()
	if err := sup.Initialize(bgCtx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() { sup.Shutdown(bgCtx) })
	waitUntil(t, func() bool { return sup.HealthSnapshot(bgCtx)["status"] == "ready" })
	oldPID := sup.CurrentPID()

	// Temporarily delay Clash readiness so we can cancel caller ctx right after Reload enters restartAndProbe.
	ready.Store(false)
	reqCtx, reqCancel := context.WithCancel(bgCtx)
	defer reqCancel()

	type reloadResult struct {
		res  ApplyResponse
		code int
	}
	done := make(chan reloadResult, 1)
	go func() {
		res, code := sup.Reload(reqCtx, 2*time.Second)
		done <- reloadResult{res: res, code: code}
	}()

	// Wait until old child is replaced (inside restartAndProbe), then cancel caller HTTP ctx and make Clash ready.
	waitUntil(t, func() bool {
		pid := sup.CurrentPID()
		return pid != oldPID
	})
	reqCancel()
	time.Sleep(40 * time.Millisecond)
	ready.Store(true)

	select {
	case out := <-done:
		if out.code != 200 || !out.res.OK || !out.res.Applied {
			t.Fatalf("expected Reload to succeed despite caller ctx cancel, got code=%d res=%+v", out.code, out.res)
		}
		if out.res.PID == 0 || out.res.PID == oldPID || sup.CurrentPID() != out.res.PID {
			t.Fatalf("expected live new sing-box PID != %d, got res.PID=%d current=%d", oldPID, out.res.PID, sup.CurrentPID())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Reload timed out")
	}
}

func TestDataplaneReadyRequiresNFTTables(t *testing.T) {
	dir := t.TempDir()
	// Stub ip returning all expected rules/routes so nft table presence is the sole variable.
	writeTestFile(t, filepath.Join(dir, "ip"), `#!/bin/sh
case "$*" in
 "-4 -N rule show")
   echo '1000: from all fwmark 0x1/0x1 lookup 100'
   echo '1100: from all fwmark 0x2/0x2 lookup 101'
   echo '2000: from all fwmark 0x1000/0x1000 lookup 90' ;;
 "-4 route show table 90") echo 'default via 192.0.2.2 dev eth1' ;;
 "-4 route show table 100") echo 'local default dev lo scope host' ;;
 "-4 route show table 101") echo 'default dev lo scope link' ;;
 *) exit 1 ;;
esac
`, 0o755)
	writeTestFile(t, filepath.Join(dir, "nft"), `#!/bin/sh
if [ "$1" = "list" ] && [ "$2" = "table" ] && [ "$3" = "inet" ]; then
  if [ -f "$FAKE_NFT_DIR/$4" ]; then
    echo "table inet $4 {}"
    exit 0
  fi
fi
exit 1
`, 0o755)

	t.Setenv("GATEWAY_PBR_GW", "192.0.2.2")
	t.Setenv("FAKE_NFT_DIR", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx := context.Background()

	// 1. side_router + tproxy requires policygate_tproxy
	cfgSideTProxy := Config{NetworkMode: "side_router", ProxyEngine: "tproxy"}
	if dataplaneReady(ctx, cfgSideTProxy) {
		t.Fatal("expected side_router/tproxy dataplaneReady=false when policygate_tproxy table is missing")
	}
	writeTestFile(t, filepath.Join(dir, "policygate_tproxy"), "", 0o600)
	if !dataplaneReady(ctx, cfgSideTProxy) {
		t.Fatal("expected side_router/tproxy dataplaneReady=true once policygate_tproxy exists")
	}

	// 2. pbr_return + tproxy requires BOTH policygate_pbr (or legacy pbr_return) AND policygate_tproxy
	cfgPBR := Config{NetworkMode: "pbr_return", ProxyEngine: "tproxy", TransitIface: "eth1"}
	if dataplaneReady(ctx, cfgPBR) {
		t.Fatal("expected pbr_return dataplaneReady=false when policygate_pbr is missing")
	}
	writeTestFile(t, filepath.Join(dir, "policygate_pbr"), "", 0o600)
	if !dataplaneReady(ctx, cfgPBR) {
		t.Fatal("expected pbr_return dataplaneReady=true when both policygate_pbr and policygate_tproxy exist")
	}
	_ = os.Remove(filepath.Join(dir, "policygate_tproxy"))
	if dataplaneReady(ctx, cfgPBR) {
		t.Fatal("expected pbr_return dataplaneReady=false when policygate_tproxy is missing even if policygate_pbr exists")
	}

	// 3. side_router + tun requires policygate_tun
	var loName string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				loName = iface.Name
				break
			}
		}
	}
	if loName == "" {
		t.Fatal("missing loopback interface")
	}
	cfgTun := Config{NetworkMode: "side_router", ProxyEngine: "tun", TunIface: loName}
	if dataplaneReady(ctx, cfgTun) {
		t.Fatal("expected side_router/tun dataplaneReady=false when policygate_tun is missing")
	}
	writeTestFile(t, filepath.Join(dir, "policygate_tun"), "", 0o600)
	if !dataplaneReady(ctx, cfgTun) {
		t.Fatal("expected side_router/tun dataplaneReady=true once policygate_tun exists")
	}
}

func TestRestartAndProbeRetriesDataplaneAndTriggersReconcile(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeSingBox(t, dir)
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{}`, 0o600)

	reconcileFlag := filepath.Join(dir, "reconciled")
	hook := filepath.Join(dir, "dp-hook")
	writeTestFile(t, hook, fmt.Sprintf(`#!/bin/sh
if [ "$1" = "reconcile" ]; then
  echo "1" >> %q
fi
exit 0
`, reconcileFlag), 0o755)

	logs := NewLogBuffer(200)
	cfg := Config{
		SingBoxBin:       fakeBin,
		ConfigPath:       cfgPath,
		BootstrapConfig:  "../../bootstrap-config.json",
		NetworkMode:      "pbr_return",
		ProxyEngine:      "tproxy",
		StopGraceTimeout: time.Second,
		StabilityWindow:  30 * time.Millisecond,
		ProbeInterval:    15 * time.Millisecond,
		VerifyTimeout:    time.Second,
	}
	sup := NewSupervisor(cfg, logs, NewDataplaneHook(hook, logs))

	// Dataplane reports false until reconcile hook runs once.
	sup.dataplaneReadyFn = func(ctx context.Context, _ Config) bool {
		_, err := os.Stat(reconcileFlag)
		return err == nil
	}

	ctx := context.Background()
	if err := sup.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() { sup.Shutdown(ctx) })

	res, code := sup.Reload(ctx, 1500*time.Millisecond)
	if code != 200 || !res.OK || res.PID == 0 {
		t.Fatalf("expected Reload to self-heal dataplane via reconcile and succeed, got code=%d res=%+v", code, res)
	}
	raw, err := os.ReadFile(reconcileFlag)
	if err != nil || strings.Count(string(raw), "1") != 1 {
		t.Fatalf("expected reconcile hook to be invoked exactly once, got content=%q err=%v", string(raw), err)
	}

	// Persistent dataplane outage should fail cleanly at deadline with the explicit error.
	sup.dataplaneReadyFn = func(ctx context.Context, _ Config) bool { return false }
	resFail, codeFail := sup.Reload(ctx, 250*time.Millisecond)
	if codeFail != 500 || resFail.OK || resFail.Error == nil || !strings.Contains(*resFail.Error, "required dataplane rule or route missing") {
		t.Fatalf("expected 500 with missing dataplane error, got code=%d res=%+v", codeFail, resFail)
	}
}

func TestWANProbeDockerBridgeFilterAndIPv6LocalAddrFallback(t *testing.T) {
	// P1-07a: br-wan / br-lan / br-guest / br0 are legitimate host bridges; br-<12hex> is Docker.
	for _, validHostBridge := range []string{"br-wan", "br-lan", "br-guest", "br0", "br-12345", "br-0123456789ag"} {
		if isVirtualOrTunnelIfaceName(validHostBridge) {
			t.Fatalf("expected host bridge %q NOT to be classified as virtual", validHostBridge)
		}
	}
	for _, virtualIface := range []string{"br-0123456789ab", "br-abcdef012345", "docker0", "vethabc123", "wg0", "tailscale0", "tun0"} {
		if !isVirtualOrTunnelIfaceName(virtualIface) {
			t.Fatalf("expected %q to be classified as virtual/tunnel", virtualIface)
		}
	}

	// Helper to spin up a local HTTPS echo server and redirect dial attempts to its listener.
	echoV6 := "2606:2800:220:1:248:1893:25c8:1946"
	s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(echoV6 + "\n"))
	})
	srvAddr1 := strings.TrimPrefix(s1.URL, "https://")

	t.Run("falls_back_to_second_stable_ipv6_local_addr", func(t *testing.T) {
		cand1 := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1001")
		cand2 := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")

		var (
			mu        sync.Mutex
			attempted []string
		)
		dialCtrl, _ := newTestBypassDialControl()

		prober := newWANProberWithOptions(Config{}, wanProbeOptions{
			v4Sources: []wanEchoSource{},
			v6Sources: []wanEchoSource{
				{Name: "v6-a", URL: "https://example.com/a"},
				{Name: "v6-b", URL: "https://example.com/b"},
			},
			rootCAs:            makeCertPool(c1),
			allowLoopbackDial:  false,
			disableRateLimit:   true,
			socketMarkSet:      true,
			socketMark:         defaultWANProbeMark,
			dialControlFactory: dialCtrl,
			listInterfaces: func() ([]localInterfaceAddr, error) {
				return []localInterfaceAddr{
					{InterfaceName: "br-lan", Addr: cand1, IsUp: true, FlagsKnown: true},
					{InterfaceName: "br-wan", Addr: cand2, IsUp: true, FlagsKnown: true},
				}, nil
			},
			lookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:2001")}, nil
			},
			dialAttemptFunc: func(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
				localStr := "<nil>"
				if tcpAddr, ok := dialer.LocalAddr.(*net.TCPAddr); ok && tcpAddr != nil {
					localStr = tcpAddr.IP.String()
				}
				mu.Lock()
				attempted = append(attempted, localStr)
				mu.Unlock()

				if localStr == cand1.String() {
					return nil, errors.New("simulated blackholed IPv6 source")
				}
				localDialer := &net.Dialer{Timeout: dialer.Timeout, Control: dialer.Control}
				return localDialer.DialContext(ctx, "tcp", srvAddr1)
			},
		})

		res := prober.Probe(context.Background())
		if res.IPv6.EvidenceLevel != "verified_direct" || res.IPv6.CandidateIP != echoV6 || res.IPv6.MatchedInterface != "br-wan" {
			t.Fatalf("expected verified_direct via br-wan after fallback, got %+v", res.IPv6)
		}
		mu.Lock()
		gotAttempts := append([]string(nil), attempted...)
		mu.Unlock()
		if len(gotAttempts) < 4 {
			t.Fatalf("expected both sources to try cand1 then fallback to cand2, got attempts=%v", gotAttempts)
		}
	})

	t.Run("falls_back_to_unbound_default_route_when_all_local_candidates_fail", func(t *testing.T) {
		cand1 := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1001")
		var sawUnbound atomic.Bool
		dialCtrl, _ := newTestBypassDialControl()

		prober := newWANProberWithOptions(Config{}, wanProbeOptions{
			v4Sources: []wanEchoSource{},
			v6Sources: []wanEchoSource{
				{Name: "v6-a", URL: "https://example.com/a"},
				{Name: "v6-b", URL: "https://example.com/b"},
			},
			rootCAs:            makeCertPool(c1),
			allowLoopbackDial:  false,
			disableRateLimit:   true,
			socketMarkSet:      true,
			socketMark:         defaultWANProbeMark,
			dialControlFactory: dialCtrl,
			listInterfaces: func() ([]localInterfaceAddr, error) {
				return []localInterfaceAddr{
					{InterfaceName: "eth0", Addr: cand1, IsUp: true, FlagsKnown: true},
				}, nil
			},
			lookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:2001")}, nil
			},
			dialAttemptFunc: func(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
				if dialer.LocalAddr != nil {
					return nil, errors.New("simulated non-routable explicit LocalAddr")
				}
				sawUnbound.Store(true)
				localDialer := &net.Dialer{Timeout: dialer.Timeout, Control: dialer.Control}
				return localDialer.DialContext(ctx, "tcp", srvAddr1)
			},
		})

		res := prober.Probe(context.Background())
		if !sawUnbound.Load() {
			t.Fatal("expected fallback to unbound LocalAddr=nil")
		}
		if res.IPv6.SourcesSucceeded != 2 || res.IPv6.CandidateIP != echoV6 {
			t.Fatalf("expected 2/2 IPv6 echo success via unbound fallback, got %+v", res.IPv6)
		}
	})
}

func TestWANProbeCustomResolverDialControlAndMultiIPFallback(t *testing.T) {
	// P1-08a: newWANProbeResolver passes SO_MARK + SO_BINDTODEVICE for non-loopback nameservers,
	// and strips bindIface (keeping SO_MARK) for loopback nameservers.
	type recordedCtrl struct {
		mark      int
		bindIface string
	}
	var (
		mu       sync.Mutex
		recorded []recordedCtrl
	)
	fakeCtrlBuilder := func(mark int, bindIface string, onMarkApplied func(int)) func(network, address string, c syscall.RawConn) error {
		mu.Lock()
		recorded = append(recorded, recordedCtrl{mark: mark, bindIface: bindIface})
		mu.Unlock()
		return func(network, address string, c syscall.RawConn) error {
			return errors.New("stop-after-control-check")
		}
	}

	resolver := newWANProbeResolver(defaultWANProbeMark, "eth0", time.Second, fakeCtrlBuilder)
	if !resolver.PreferGo {
		t.Fatal("expected custom WAN probe resolver to set PreferGo=true")
	}

	// Non-loopback nameserver -> must preserve bindIface="eth0" and mark=0x0200.
	_, _ = resolver.Dial(context.Background(), "udp", "93.184.216.34:53")
	// Loopback IPv4/IPv6 nameservers -> must clear bindIface="" while preserving mark=0x0200.
	_, _ = resolver.Dial(context.Background(), "udp", "127.0.0.1:53")
	_, _ = resolver.Dial(context.Background(), "udp", "[::1]:53")

	mu.Lock()
	got := append([]recordedCtrl(nil), recorded...)
	mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("expected 3 dialControlBuilder invocations, got %+v", got)
	}
	if got[0].mark != defaultWANProbeMark || got[0].bindIface != "eth0" {
		t.Fatalf("expected non-loopback DNS dial to keep mark+eth0, got %+v", got[0])
	}
	if got[1].mark != defaultWANProbeMark || got[1].bindIface != "" {
		t.Fatalf("expected 127.0.0.1 DNS dial to keep mark and drop bindIface, got %+v", got[1])
	}
	if got[2].mark != defaultWANProbeMark || got[2].bindIface != "" {
		t.Fatalf("expected [::1] DNS dial to keep mark and drop bindIface, got %+v", got[2])
	}

	// P1-08b: queryEchoSource tries all valid resolved IPs instead of failing on the first unreachable IP.
	s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("93.184.216.34\n"))
	})
	srvAddr := strings.TrimPrefix(s1.URL, "https://")
	deadIP := netip.MustParseAddr("93.184.216.35")
	liveIP := netip.MustParseAddr("93.184.216.34")

	var (
		dialMu    sync.Mutex
		dialOrder []string
	)
	dialCtrl, _ := newTestBypassDialControl()
	prober := newWANProberWithOptions(Config{}, wanProbeOptions{
		v4Sources: []wanEchoSource{
			{Name: "s1", URL: "https://example.com/1"},
			{Name: "s2", URL: "https://example.com/2"},
		},
		v6Sources:          []wanEchoSource{},
		rootCAs:            makeCertPool(c1),
		allowLoopbackDial:  false,
		disableRateLimit:   true,
		socketMarkSet:      true,
		socketMark:         defaultWANProbeMark,
		dialControlFactory: dialCtrl,
		listInterfaces: func() ([]localInterfaceAddr, error) {
			return []localInterfaceAddr{
				{InterfaceName: "eth0", Addr: liveIP, IsUp: true},
			}, nil
		},
		lookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{deadIP, liveIP}, nil
		},
		dialAttemptFunc: func(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			dialMu.Lock()
			dialOrder = append(dialOrder, host)
			dialMu.Unlock()
			if host == deadIP.String() {
				return nil, errors.New("simulated dead first DNS IP")
			}
			localDialer := &net.Dialer{Timeout: dialer.Timeout, Control: dialer.Control}
			return localDialer.DialContext(ctx, "tcp", srvAddr)
		},
	})

	res := prober.Probe(context.Background())
	if res.IPv4.EvidenceLevel != "verified_direct" || res.IPv4.CandidateIP != liveIP.String() || res.IPv4.SourcesSucceeded != 2 {
		t.Fatalf("expected 2/2 verified_direct via second resolved IP, got %+v", res.IPv4)
	}
	dialMu.Lock()
	orderCopy := append([]string(nil), dialOrder...)
	dialMu.Unlock()
	if len(orderCopy) < 4 {
		t.Fatalf("expected deadIP then liveIP attempts for both sources, got %v", orderCopy)
	}
}
