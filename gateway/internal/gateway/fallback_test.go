package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/fallbackspec"
)

type mockClashServer struct {
	mu             sync.Mutex
	secret         string
	proxies        map[string]clashProxyEntry
	delays         map[string]int // <=0 means 504 error
	delayCalls     map[string]int
	selectCalls    []string
	rawPaths       []string
	authViolations int
	probeDelayWait time.Duration
	inflightProbes atomic.Int32
	maxInflight    atomic.Int32
	srv            *httptest.Server
}

func newMockClashServer(t *testing.T, secret string) *mockClashServer {
	t.Helper()
	m := &mockClashServer{
		secret:     secret,
		proxies:    make(map[string]clashProxyEntry),
		delays:     make(map[string]int),
		delayCalls: make(map[string]int),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockClashServer) handle(w http.ResponseWriter, r *http.Request) {
	if m.secret != "" && r.Header.Get("Authorization") != "Bearer "+m.secret {
		m.mu.Lock()
		m.authViolations++
		m.mu.Unlock()
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	escPath := r.URL.EscapedPath()
	m.mu.Lock()
	m.rawPaths = append(m.rawPaths, escPath)
	m.mu.Unlock()

	if escPath == "/proxies" && r.Method == http.MethodGet {
		m.mu.Lock()
		cp := make(map[string]clashProxyEntry, len(m.proxies))
		for k, v := range m.proxies {
			cp[k] = v
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(clashProxiesResp{Proxies: cp})
		return
	}

	if strings.HasPrefix(escPath, "/proxies/") && strings.HasSuffix(escPath, "/delay") && r.Method == http.MethodGet {
		cur := m.inflightProbes.Add(1)
		for {
			prev := m.maxInflight.Load()
			if cur <= prev || m.maxInflight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer m.inflightProbes.Add(-1)

		if m.probeDelayWait > 0 {
			time.Sleep(m.probeDelayWait)
		}

		encName := strings.TrimSuffix(strings.TrimPrefix(escPath, "/proxies/"), "/delay")
		name, err := url.PathUnescape(encName)
		if err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.delayCalls[name]++
		delay, ok := m.delays[name]
		m.mu.Unlock()
		if !ok || delay <= 0 {
			http.Error(w, `{"message":"timeout"}`, http.StatusGatewayTimeout)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(clashDelayResp{Delay: delay})
		return
	}

	if strings.HasPrefix(escPath, "/proxies/") && r.Method == http.MethodPut {
		encName := strings.TrimPrefix(escPath, "/proxies/")
		groupName, err := url.PathUnescape(encName)
		if err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		entry := m.proxies[groupName]
		entry.Name = groupName
		entry.Now = body.Name
		m.proxies[groupName] = entry
		m.selectCalls = append(m.selectCalls, groupName+"="+body.Name)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}

	http.NotFound(w, r)
}

func (m *mockClashServer) setProxy(name, typ, now string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxies[name] = clashProxyEntry{Name: name, Type: typ, Now: now}
}

func (m *mockClashServer) setDelay(name string, ms int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delays[name] = ms
}

func (m *mockClashServer) getNow(group string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.proxies[group].Now
}

func (m *mockClashServer) getDelayCalls(node string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.delayCalls[node]
}

func TestFallbackControllerSteadyIPFailoverAndFailbackWithSpecialChars(t *testing.T) {
	const (
		secret = "test-clash-secret-token"
		group  = "🇺🇸 美国 | Fallback"
		node1  = "Alpha|US >> Node-1"
		node2  = "US/West Node 2"
		node3  = "🇺🇸 Backup #3"
	)

	mock := newMockClashServer(t, secret)
	mock.setProxy(group, "Selector", node1)
	mock.setDelay(node1, 450) // high latency primary
	mock.setDelay(node2, 20)  // fast backup
	mock.setDelay(node3, 30)

	logs := NewLogBuffer(100, secret)
	ctrl := NewFallbackController(logs)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	ctrl.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 group,
				Kind:                "region",
				Members:             []string{node1, node2, node3},
				URL:                 "http://cp.cloudflare.com/generate_204",
				IntervalSec:         30,
				TimeoutMs:           3000,
				MaxFailedTimes:      3,
				RecoverSuccessTimes: 2,
				SwitchCooldownSec:   180,
				AutoFailback:        true,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-v1", clashAPIInfo{Listen: mock.srv.URL, Secret: secret}, false)
	defer ctrl.Stop()

	// Wait briefly for initial reconcile to finish.
	time.Sleep(50 * time.Millisecond)

	// 1. Steady-IP: primary healthy with 450ms should NOT switch and should NOT probe backup.
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow(group); got != node1 {
		t.Fatalf("steady-IP violated: expected %q, got %q", node1, got)
	}
	if calls := mock.getDelayCalls(node2); calls != 0 {
		t.Fatalf("steady-IP should not probe backup when primary is healthy, got %d calls", calls)
	}

	// 2. Primary fails 3 times -> failover to node2 (special chars + slash escaped properly).
	mock.setDelay(node1, 0)
	for i := 1; i <= 2; i++ {
		advance(31 * time.Second)
		ctrl.runOnce(ctx, true)
		if got := mock.getNow(group); got != node1 {
			t.Fatalf("failover triggered too early on failure %d: got %q", i, got)
		}
	}
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow(group); got != node2 {
		t.Fatalf("expected failover to %q after 3 failures, got %q", node2, got)
	}
	snap := ctrl.StatusSnapshot()
	if len(snap.Groups) != 1 || snap.Groups[0].Mode != fallbackModeFailover {
		t.Fatalf("expected failover mode, got %+v", snap)
	}

	// Verify URL escaping for '/' in node2 ("US/West Node 2" -> "US%2FWest%20Node%202") and Bearer auth.
	mock.mu.Lock()
	if mock.authViolations != 0 {
		t.Fatalf("expected 0 auth violations, got %d", mock.authViolations)
	}
	sawEscapedSlash := false
	for _, p := range mock.rawPaths {
		if strings.Contains(p, "US%2FWest%20Node%202") {
			sawEscapedSlash = true
			break
		}
	}
	mock.mu.Unlock()
	if !sawEscapedSlash {
		t.Fatalf("expected escaped slash path for node2, got paths: %v", mock.rawPaths)
	}

	// 3. Primary recovers, but cooldown (3m) has not elapsed -> must NOT failback yet.
	mock.setDelay(node1, 120)
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true) // 1st recovery probe
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true) // 2nd recovery probe, still < 3m cooldown
	if got := mock.getNow(group); got != node2 {
		t.Fatalf("failback violated cooldown: switched to %q prematurely", got)
	}

	// Advance past 3m cooldown -> next probe triggers debounced failback to primary.
	advance(3 * time.Minute)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow(group); got != node1 {
		t.Fatalf("expected failback to %q after cooldown + recover successes, got %q", node1, got)
	}
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeAuto {
		t.Fatalf("expected auto mode after failback, got %q", mode)
	}
}

func TestFallbackControllerManualOverrideRescueAndResume(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("us-region", "Selector", "US-1")
	mock.setDelay("US-1", 100)
	mock.setDelay("US-2", 80)
	mock.setDelay("US-3", 90)

	ctrl := NewFallbackController(NewLogBuffer(100))
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	ctrl.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 "us-region",
				Kind:                "region",
				Members:             []string{"US-1", "US-2", "US-3"},
				URL:                 "http://cp.cloudflare.com/generate_204",
				IntervalSec:         60,
				TimeoutMs:           3000,
				MaxFailedTimes:      2,
				RecoverSuccessTimes: 1,
				SwitchCooldownSec:   1,
				AutoFailback:        true,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-v1", clashAPIInfo{Listen: mock.srv.URL}, false)
	defer ctrl.Stop()
	time.Sleep(50 * time.Millisecond)

	// User manually switches to US-2 in Clash API.
	mock.setProxy("us-region", "Selector", "US-2")
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true)
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeManualOverride {
		t.Fatalf("expected manual_override mode, got %q", mode)
	}
	// Another tick while US-2 is healthy must NOT auto-failback to US-1.
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow("us-region"); got != "US-2" {
		t.Fatalf("manual_override should not auto-failback while healthy, got %q", got)
	}

	// Resume API restores automatic mode and fails back to healthy primary US-1.
	advance(61 * time.Second)
	resumed, err := ctrl.Resume(ctx, "us-region")
	if err != nil || resumed != 1 {
		t.Fatalf("Resume failed: resumed=%d err=%v", resumed, err)
	}
	if got := mock.getNow("us-region"); got != "US-1" {
		t.Fatalf("expected Resume to restore healthy primary US-1, got %q", got)
	}

	// Manual override again -> overridden node dies -> rescue failover kicks in!
	mock.setProxy("us-region", "Selector", "US-2")
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true)
	mock.setDelay("US-2", 0)
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true) // fail 1
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true) // fail 2 -> rescue to US-1
	if got := mock.getNow("us-region"); got != "US-1" {
		t.Fatalf("expected rescue failover from dead US-2 to US-1, got %q", got)
	}
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeAuto {
		t.Fatalf("expected auto mode after rescue to primary, got %q", mode)
	}
}

func TestFallbackControllerNestedGroupsAndDegraded(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("region-a", "Selector", "A-1")
	mock.setProxy("scene-top", "Selector", "region-a")
	mock.setDelay("A-1", 0)
	mock.setDelay("A-2", 0)

	logs := NewLogBuffer(100)
	ctrl := NewFallbackController(logs)
	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:            "scene-top",
				Kind:           "scene",
				Members:        []string{"region-a", "🎯 全球直连"},
				IntervalSec:    60,
				MaxFailedTimes: 1,
				AutoFailback:   true,
			},
			{
				Tag:            "region-a",
				Kind:           "region",
				Members:        []string{"A-1", "A-2"},
				IntervalSec:    60,
				MaxFailedTimes: 1,
				AutoFailback:   true,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-nested", clashAPIInfo{Listen: mock.srv.URL}, false)
	defer ctrl.Stop()
	time.Sleep(50 * time.Millisecond)

	// Single tick evaluates region-a first (degraded) then scene-top (switches to direct).
	ctrl.runOnce(ctx, true)
	snap := ctrl.StatusSnapshot()
	byTag := map[string]FallbackGroupStatus{}
	for _, g := range snap.Groups {
		byTag[g.Tag] = g
	}
	if byTag["region-a"].Mode != fallbackModeDegraded {
		t.Fatalf("expected region-a degraded, got %+v", byTag["region-a"])
	}
	if mock.getNow("scene-top") != "🎯 全球直连" || byTag["scene-top"].Mode != fallbackModeFailover {
		t.Fatalf("expected scene-top failover to direct, now=%q state=%+v", mock.getNow("scene-top"), byTag["scene-top"])
	}

	// Second tick while still degraded must not spam duplicate degraded logs.
	beforeLines := len(logs.Query("failover", "warn", 100))
	ctrl.runOnce(ctx, true)
	afterLines := len(logs.Query("failover", "warn", 100))
	if afterLines != beforeLines {
		t.Fatalf("expected deduplicated degraded warning log, before=%d after=%d", beforeLines, afterLines)
	}
}

func TestFallbackControllerClashAPIDisabledDegradesCleanly(t *testing.T) {
	logs := NewLogBuffer(100)
	ctrl := NewFallbackController(logs)
	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{Tag: "hk-region", Kind: "region", Members: []string{"HK-1", "HK-2"}},
		},
	}
	ctrl.Apply(context.Background(), spec, "sha-no-clash", clashAPIInfo{Listen: ""}, false)
	defer ctrl.Stop()

	snap := ctrl.StatusSnapshot()
	if snap.Enabled {
		t.Fatalf("expected enabled=false when clash_api is disabled")
	}
	if snap.Reason != "clash_api_disabled" {
		t.Fatalf("expected reason=clash_api_disabled, got %q", snap.Reason)
	}
	if _, err := ctrl.Resume(context.Background(), "hk-region"); err == nil {
		t.Fatalf("expected error from Resume when controller disabled")
	}
}

func TestFallbackControllerCacheFileResetOnNewConfigAndZeroGoroutineLeak(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("hk-region", "Selector", "HK-2") // stale cache_file pointing to backup
	mock.setDelay("HK-1", 40)
	mock.setDelay("HK-2", 50)

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{Tag: "hk-region", Kind: "region", Members: []string{"HK-1", "HK-2"}, IntervalSec: 60},
		},
	}

	baseGoroutines := runtime.NumGoroutine()
	ctrl := NewFallbackController(NewLogBuffer(100))
	ctrl.Apply(context.Background(), spec, "sha-new", clashAPIInfo{Listen: mock.srv.URL}, true)

	// Initial reconcile should reset stale cache_file HK-2 -> healthy primary HK-1.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mock.getNow("hk-region") == "HK-1" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := mock.getNow("hk-region"); got != "HK-1" {
		t.Fatalf("expected new config apply to reset stale cache_file to HK-1, got %q", got)
	}

	ctrl.Stop()
	ctrl.httpClient.CloseIdleConnections()
	mock.srv.CloseClientConnections()
	time.Sleep(50 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+2 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}

func TestProbeHubSingleflightAndConcurrencyCap(t *testing.T) {
	var calls atomic.Int32
	var inflight atomic.Int32
	var maxSeen atomic.Int32

	hub := newProbeHub(2, time.Now, func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error) {
		cur := inflight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inflight.Add(-1)
		calls.Add(1)
		time.Sleep(30 * time.Millisecond)
		return 42, nil
	})

	var wg sync.WaitGroup
	// 5 concurrent probes for the same node -> deduplicated into 1 call.
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, delay, err := hub.Probe(context.Background(), "same-node", "http://cp.cloudflare.com/generate_204", 3000, time.Second)
			if err != nil || !ok || delay != 42 {
				t.Errorf("unexpected probe result: ok=%v delay=%d err=%v", ok, delay, err)
			}
		}()
	}
	// 4 distinct nodes -> bounded by semaphore cap=2.
	for _, n := range []string{"n1", "n2", "n3", "n4"} {
		wg.Add(1)
		go func(node string) {
			defer wg.Done()
			_, _, _ = hub.Probe(context.Background(), node, "http://cp.cloudflare.com/generate_204", 3000, time.Second)
		}(n)
	}
	wg.Wait()

	if calls.Load() != 5 {
		t.Fatalf("expected 5 total underlying probes (1 dedup + 4 distinct), got %d", calls.Load())
	}
	if maxSeen.Load() > 2 {
		t.Fatalf("expected max concurrency <= 2, got %d", maxSeen.Load())
	}
}
