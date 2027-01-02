package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func escapeConfig(t *testing.T) Config {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pg-escape-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	installFakeIP(t, dir, "lo")
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "1")
	t.Setenv("GATEWAY_CTL_SOCKET", "")
	t.Setenv("GATEWAY_PBR_READY_RETRIES", "8")
	c := Config{ConfigPath: filepath.Join(dir, "config.json"), SingBoxBin: writeFakeSingBox(t, dir),
		Token: "private-control-token", NetworkMode: "side_router", ProxyEngine: "tproxy", LANIface: "auto", DataplaneScript: filepath.Join(dir, "hook"),
		StabilityWindow: 50 * time.Millisecond, ProbeInterval: 10 * time.Millisecond, VerifyTimeout: time.Second, StopGraceTimeout: time.Second, MaxRequestBytes: 4096,
		DNS: builtinDNSConfig{Enabled: true, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1053", LogCapacity: 200, Timeout: time.Second, RewritesPath: filepath.Join(dir, "rules.json")},
	}
	writeTestFile(t, c.ConfigPath, `{}`, 0600)
	writeTestFile(t, c.DataplaneScript, `#!/bin/sh
echo "$1 $GATEWAY_PBR_READY_RETRIES" >> "$FAKE_NET/actions"
if [ "$1" = apply ] && [ -f "$FAKE_NET/fail" ]; then
 echo "transit not ready private-control-token" >&2
 exit 1
fi
`, 0700)
	return c
}

func escapeServer(t *testing.T, c Config) *Server {
	t.Helper()
	s, err := StartEmbedded(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.StopEmbedded)
	return s
}

func escapeRequest(t *testing.T, s *Server, path, body string, want int) map[string]any {
	t.Helper()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	w := httptest.NewRecorder()
	s.DispatchLocal(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	var out map[string]any
	if w.Code != want || json.Unmarshal(w.Body.Bytes(), &out) != nil || strings.Contains(w.Body.String(), "private-control-token") {
		t.Fatalf("%s = %d %s", path, w.Code, w.Body.String())
	}
	return out
}

func TestEscapeHatchDataplaneDNSAndApply(t *testing.T) {
	c := escapeConfig(t)
	dir := filepath.Dir(c.ConfigPath)
	fail := filepath.Join(dir, "fail")
	writeTestFile(t, fail, "", 0600)
	primary, fb := startFakeDNSAt(t, "127.0.0.1:1053"), startFakeDNS(t)
	c.DNS.Upstream = primary.addr
	c.DNS.FallbackUpstreams = []string{fb.addr}
	c.SocketPath = filepath.Join(dir, "ctl.sock")
	t.Setenv("GATEWAY_CTL_SOCKET", c.SocketPath)
	c.DNS.Listen = "127.0.0.1:53"
	s, err := StartEmbedded(context.Background(), c)
	if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES) {
		t.Logf("local port 53 unavailable (%v), exercising real UDP/TCP on a shared ephemeral port", err)
		c.DNS.Listen = "127.0.0.1:0"
		s, err = StartEmbedded(context.Background(), c)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer s.StopEmbedded()
	t.Log("serving UDP and TCP on", s.dns.tcp.Addr(), "primary", primary.addr)
	if !s.supervisor.InEscapeHatch() || s.supervisor.lifecycle.Err() != nil || s.supervisor.IsShuttingDown() || s.Ready(context.Background()) || Healthcheck(c) != 1 {
		t.Fatal("expected live control plane with failed readiness")
	}
	if fileExists(c.LKGEnvPath()) {
		t.Fatal("saved broken startup")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "actions")); !strings.HasPrefix(string(raw), "apply 8\nclear 8\n") {
		t.Fatal(string(raw))
	}
	for _, path := range []string{"/v1/healthz", "/v1/readyz"} {
		body := escapeRequest(t, s, path, "", 503)
		if body["ok"] != false || body["status"] != "escape_hatch" || body["escape_hatch"] != true || body["dns_running"] != true || body["escape_hatch_kind"] != "dataplane" || !strings.Contains(fmt.Sprint(body["escape_hatch_reason"]), "transit not ready") {
			t.Fatal(body)
		}
	}
	for _, path := range []string{"/v1/info", "/v1/status", "/v1/dns/status"} {
		body := escapeRequest(t, s, path, "", 200)
		if body["escape_hatch"] != true || fmt.Sprint(body["escape_hatch_upstreams"]) != "["+fb.addr+"]" {
			t.Fatal(body)
		}
	}
	h, m := testElection(t)
	now := time.Now()
	if err := h.promote(now, true); err != nil {
		t.Fatal(err)
	}
	standby, peer := testElection(t)
	standby.cfg.NodeID = "gw-standby"
	h.epoch = 1
	var resigned bool
	h.sendHook = func(p haPacket) {
		resigned = p.MsgType == MsgResign && p.EffectivePriority == 0
		standby.receive(p, time.Now())
	}
	h.recordHealth(s.haHealth(context.Background()), now)
	if h.Status().LocalHealthy || !resigned || m.dels != 2 || h.state != haStandby {
		t.Fatal(h.Status())
	}
	if standby.state != haActive || len(peer.ips) != 2 || time.Since(now) >= 3*time.Second {
		t.Fatal(standby.Status())
	}

	if err := s.dns.rules.change(nil, &dnsRewrite{"nas.test", "192.0.2.99"}); err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp", "tcp"} {
		for name, ip := range map[string]string{"nas.test": "192.0.2.99", "public.test": "192.0.2.7"} {
			got := dnsExchange(t, s.dns, network, dnsTestQuery(name, dnsA, false))
			if len(got.answers) != 1 || got.answers[0].Value != ip {
				t.Fatal(network, got)
			}
		}
	}
	if primary.udpCount.Load()+primary.tcpCount.Load() != 0 || fb.udpCount.Load() != 1 || fb.tcpCount.Load() != 1 || s.dns.cache.size() != 0 {
		t.Fatal("unexpected primary or cache use")
	}
	const candidate = `{"config_json":"{}","commit_sha":"fixed"}`
	escapeRequest(t, s, "/v1/apply", candidate, 500)
	if !s.supervisor.InEscapeHatch() || s.supervisor.CurrentPID() != 0 {
		t.Fatal("hook failure escaped")
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	escapeRequest(t, s, "/v1/apply", `{"config_json":"{\"__crash_on_run__\": true}"}`, 500)
	if !s.supervisor.InEscapeHatch() || s.supervisor.CurrentPID() != 0 {
		t.Fatal("failed candidate escaped")
	}
	s.dns.breakerMu.Lock()
	s.dns.primaryOpenUntil = time.Now().Add(time.Minute)
	s.dns.breakerMu.Unlock()
	escapeRequest(t, s, "/v1/apply", candidate, 200)
	if s.dns.primaryDegraded() || s.supervisor.InEscapeHatch() || s.haHealth(context.Background()) != haHealthy || Healthcheck(c) != 0 || !fileExists(c.LKGEnvPath()) {
		t.Fatal("failed to recover")
	}
	if body := escapeRequest(t, s, "/v1/readyz", "", 200); body["escape_hatch"] != false || body["escape_hatch_reason"] != nil {
		t.Fatal(body)
	}
	for _, network := range []string{"udp", "tcp"} {
		dnsExchange(t, s.dns, network, dnsTestQuery("public.test", dnsA, false))
	}
	if primary.udpCount.Load() != 1 || primary.tcpCount.Load() != 1 || fb.udpCount.Load() != 1 || fb.tcpCount.Load() != 1 {
		t.Fatal("primary not restored")
	}
	if err := s.dns.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	escapeRequest(t, s, "/v1/readyz", "", 503)
	if Healthcheck(c) != 1 || s.haHealth(context.Background()) != haProcessDown {
		t.Fatal("DNS stopped but still ready")
	}
}

func TestEscapeHatchConfigAndSingBoxRecovery(t *testing.T) {
	for _, op := range []string{"apply", "reload", "rollback"} {
		t.Run(op, func(t *testing.T) {
			c := escapeConfig(t)
			kind := "config"
			if op == "reload" {
				kind = "singbox"
				writeTestFile(t, c.ConfigPath, `{"__crash_on_run__": true}`, 0600)
			} else {
				writeTestFile(t, c.ConfigPath, "{", 0600)
			}
			s := escapeServer(t, c)
			info := escapeRequest(t, s, "/v1/status", "", 200)
			if info["escape_hatch_kind"] != kind || info["escape_hatch_since"] == nil || fmt.Sprint(info["escape_hatch_upstreams"]) != "[223.5.5.5:53 119.29.29.29:53]" {
				t.Fatal(info)
			}
			body := "{}"
			switch op {
			case "apply":
				body = `{"config_json":"{}"}`
			case "reload":
				writeTestFile(t, c.ConfigPath, "{}", 0600)
			case "rollback":
				writeTestFile(t, c.LKGPath(), "{}", 0600)
			}
			escapeRequest(t, s, "/v1/"+op, body, 200)
			if !s.Ready(context.Background()) || !fileExists(c.LKGEnvPath()) {
				t.Fatal("not ready")
			}
			raw, _ := os.ReadFile(filepath.Join(filepath.Dir(c.ConfigPath), "actions"))
			if !strings.HasSuffix(string(raw), "clear 8\napply 8\n") {
				t.Fatal(string(raw))
			}
		})
	}
}

func TestEscapeHatchFailedRollbackRestoresActive(t *testing.T) {
	c := escapeConfig(t)
	dir := filepath.Dir(c.ConfigPath)
	fail := filepath.Join(dir, "fail")
	writeTestFile(t, fail, "", 0600)
	s := escapeServer(t, c)
	if !s.supervisor.InEscapeHatch() {
		t.Fatal("expected escape hatch after dataplane failure")
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, c.LKGPath(), `{"__crash_on_run__": true}`, 0600)
	body := escapeRequest(t, s, "/v1/rollback", "{}", 500)
	pid := s.supervisor.CurrentPID()
	if body["error_code"] != "RA_ROLLBACK_FAILED" || pid <= 0 || body["pid"] != float64(pid) || syscall.Kill(pid, 0) != nil {
		t.Fatalf("rollback response %v, current pid %d", body, pid)
	}
	if s.supervisor.InEscapeHatch() || !s.Ready(context.Background()) {
		t.Fatal("restored active config did not leave escape hatch")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "actions"))
	if err != nil || !strings.HasSuffix(string(raw), "clear 8\napply 8\n") {
		t.Fatalf("dataplane actions %q, err %v", raw, err)
	}
}

func TestEscapeHatchSafetyGates(t *testing.T) {
	for _, name := range []string{"dns-disabled", "authentication", "revocations", "dns-bind"} {
		t.Run(name, func(t *testing.T) {
			c := escapeConfig(t)
			writeTestFile(t, c.ConfigPath, "{", 0600)
			switch name {
			case "dns-disabled":
				t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "0")
				c.DNS.Enabled = false
			case "authentication":
				c.HTTPListen = ":9096"
				c.Token = ""
			case "revocations":
				writeTestFile(t, c.RevocationsPath(), "bad", 0600)
			case "dns-bind":
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				c.DNS.Listen = l.Addr().String()
			}
			if s, err := StartEmbedded(context.Background(), c); err == nil {
				s.StopEmbedded()
				t.Fatal("fail-closed gate bypassed")
			}
		})
	}
}

func TestEscapeHatchCrashLoop(t *testing.T) {
	c := escapeConfig(t)
	primary, fb := startFakeDNS(t), startFakeDNS(t)
	c.DNS.Upstream, c.DNS.FallbackUpstreams = primary.addr, []string{fb.addr}
	s := escapeServer(t, c)
	q := dnsTestQuery("cached.test", dnsA, false)
	dnsExchange(t, s.dns, "udp", q)
	if s.dns.cache.size() != 1 {
		t.Fatal("expected warm cache")
	}
	writeTestFile(t, c.ConfigPath, `{"__crash_on_run__": true}`, 0600)
	process, err := os.FindProcess(s.supervisor.CurrentPID())
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, s.supervisor.InEscapeHatch)
	s.supervisor.mu.Lock()
	crashes, timer := s.supervisor.consecutiveCrashes, s.supervisor.restartTimer
	s.supervisor.mu.Unlock()
	if crashes != 3 || timer != nil || s.haHealth(context.Background()) != haProcessDown {
		t.Fatal(crashes, timer)
	}
	dnsExchange(t, s.dns, "udp", q)
	if fb.udpCount.Load() != 1 {
		t.Fatal("stale cache used in escape mode")
	}
	writeTestFile(t, c.ConfigPath, "{}", 0600)
	waitUntil(t, s.supervisor.applyMu.TryLock)
	s.supervisor.applyMu.Unlock()
	escapeRequest(t, s, "/v1/reload", "{}", 200)
	if s.dns.cache.size() != 0 {
		t.Fatal("cache not reset on exit")
	}
}

func TestEscapeHatchPeriodicRecovery(t *testing.T) {
	c := escapeConfig(t)
	dir := filepath.Dir(c.ConfigPath)
	c.NetworkMode, c.TransitIface, c.PBRGW = "pbr_return", "eth1", "198.51.100.1"
	c.DataplaneWatchInterval = time.Minute
	writeTestFile(t, filepath.Join(dir, "ip"), `#!/bin/sh
case "$*" in
 "-4 -N rule show")
 echo '1000: from all fwmark 0x1/0x1 lookup 100'
 echo '2000: from all fwmark 0x1000/0x1000 lookup 90' ;;
 "-4 route show table 100") echo 'local default dev lo scope host' ;;
 "-4 route show table 90") echo 'default via 198.51.100.1 dev eth1' ;;
 *) exit 1 ;;
esac
`, 0700)
	fail := filepath.Join(dir, "fail")
	writeTestFile(t, fail, "", 0600)
	s := escapeServer(t, c)
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	for s.supervisor.InEscapeHatch() {
		select {
		case <-deadline.C:
			t.Fatal("15s recovery timed out")
		case <-time.After(50 * time.Millisecond):
		}
	}
	waitUntil(t, s.supervisor.applyMu.TryLock)
	s.supervisor.applyMu.Unlock()
	if runtime.GOOS == "linux" && !s.supervisor.dataplaneWatchStarted {
		t.Fatal("PBR watcher not restarted")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "actions"))
	if string(raw) != "apply 8\nclear 8\napply 0\n" || os.Getenv("GATEWAY_PBR_READY_RETRIES") != "8" || !s.Ready(context.Background()) {
		t.Fatal(string(raw))
	}
}

func TestEscapeHatchStandalone(t *testing.T) {
	c := escapeConfig(t)
	t.Setenv("GATEWAY_CONFIG_PATH", c.ConfigPath)
	t.Setenv("GATEWAY_BOOTSTRAP_CONFIG", "")
	t.Setenv("SINGBOX_BIN", c.SingBoxBin)
	t.Setenv("GATEWAY_DATAPLANE_SCRIPT", c.DataplaneScript)
	t.Setenv("GATEWAY_NETWORK_MODE", "side_router")
	t.Setenv("GATEWAY_LAN_IFACE", "auto")
	t.Setenv("GATEWAY_BUILTIN_DNS_LISTEN", c.DNS.Listen)
	t.Setenv("GATEWAY_BUILTIN_DNS_REWRITES_PATH", c.DNS.RewritesPath)
	t.Setenv("GATEWAY_CTL_SOCKET", filepath.Join(filepath.Dir(c.ConfigPath), "ctl.sock"))
	t.Setenv("GATEWAY_CTL_LISTEN", "")
	t.Setenv("GATEWAY_CTL_TOKEN", c.Token)
	writeTestFile(t, c.ConfigPath, "{", 0600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	var stderr bytes.Buffer
	go func() { done <- runContext(ctx, nil, io.Discard, &stderr) }()
	cfg := LoadConfig()
	waitUntil(t, func() bool {
		conn, err := net.DialTimeout("unix", cfg.SocketPath, 100*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	if Healthcheck(cfg) != 1 {
		t.Fatal("unexpected readiness")
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", cfg.SocketPath)
	}}}
	defer client.CloseIdleConnections()
	res, body := doAuthedJSON(t, client, "GET", "/v1/healthz", cfg.Token, nil)
	if res.StatusCode != 503 || body["escape_hatch"] != true || body["dns_running"] != true {
		t.Fatal(body)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatal(code, stderr.String())
	}
}
