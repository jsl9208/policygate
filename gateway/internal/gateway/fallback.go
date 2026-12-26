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
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/fallbackspec"
)

const (
	fallbackModeAuto           = "auto"
	fallbackModeFailover       = "failover"
	fallbackModeDegraded       = "degraded"
	fallbackModeManualOverride = "manual_override"

	defaultFallbackMaxConcurrency = 4
	maxProxyChainHops             = 16
	fallbackSwitchTimeout         = 3 * time.Second
	fallbackSnapshotTimeout       = 3 * time.Second
)

// FallbackGroupStatus is the public read-only runtime status for one managed fallback group.
type FallbackGroupStatus struct {
	Tag                     string `json:"tag"`
	Kind                    string `json:"kind"`
	Mode                    string `json:"mode"`
	Primary                 string `json:"primary"`
	ExpectedNow             string `json:"expected_now"`
	ActualNow               string `json:"actual_now"`
	Interval                string `json:"interval"`
	AutoFailback            bool   `json:"auto_failback"`
	ConsecutiveFailures     int    `json:"consecutive_failures"`
	PrimaryRecoverSuccesses int    `json:"primary_recover_successes"`
	LastProbeAt             string `json:"last_probe_at,omitempty"`
	LastProbeLatencyMS      int    `json:"last_probe_latency_ms"`
	LastSwitchAt            string `json:"last_switch_at,omitempty"`
	LastReason              string `json:"last_reason,omitempty"`
}

// FallbackStatusSnapshot is returned by GET /v1/fallback/status.
type FallbackStatusSnapshot struct {
	Enabled      bool                  `json:"enabled"`
	Reason       string                `json:"reason,omitempty"`
	ConfigSHA256 string                `json:"config_sha256,omitempty"`
	Groups       []FallbackGroupStatus `json:"groups"`
}

type clashProxyEntry struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Now  string `json:"now"`
}

type clashProxiesResp struct {
	Proxies map[string]clashProxyEntry `json:"proxies"`
}

type clashDelayResp struct {
	Delay int `json:"delay"`
}

type probeKey struct {
	node      string
	url       string
	timeoutMS int
}

type probeResult struct {
	healthy bool
	delayMS int
	seq     uint64
	err     error
	at      time.Time
}

type probeInflight struct {
	done chan struct{}
	res  probeResult
}

// probeHub deduplicates concurrent delay probes, caches short-lived results,
// and bounds concurrent requests to the local Clash API.
type probeHub struct {
	mu       sync.Mutex
	nextSeq  uint64
	inflight map[probeKey]*probeInflight
	cache    map[probeKey]probeResult
	sem      chan struct{}
	clock    func() time.Time
	doProbe  func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error)
}

func newProbeHub(maxConcurrency int, clock func() time.Time, doProbe func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error)) *probeHub {
	if maxConcurrency <= 0 {
		maxConcurrency = defaultFallbackMaxConcurrency
	}
	if clock == nil {
		clock = time.Now
	}
	return &probeHub{
		inflight: make(map[probeKey]*probeInflight),
		cache:    make(map[probeKey]probeResult),
		sem:      make(chan struct{}, maxConcurrency),
		clock:    clock,
		doProbe:  doProbe,
	}
}

func (h *probeHub) Probe(ctx context.Context, node, probeURL string, timeoutMS int, cacheTTL time.Duration) (bool, int, uint64, error) {
	key := probeKey{node: node, url: probeURL, timeoutMS: timeoutMS}
	now := h.clock()

	h.mu.Lock()
	if cacheTTL > 0 {
		if cached, ok := h.cache[key]; ok && now.Sub(cached.at) < cacheTTL {
			h.mu.Unlock()
			return cached.healthy, cached.delayMS, cached.seq, cached.err
		}
	}
	if call, ok := h.inflight[key]; ok {
		h.mu.Unlock()
		select {
		case <-call.done:
			return call.res.healthy, call.res.delayMS, call.res.seq, call.res.err
		case <-ctx.Done():
			return false, 0, 0, ctx.Err()
		}
	}
	call := &probeInflight{done: make(chan struct{})}
	h.inflight[key] = call
	h.mu.Unlock()

	var res probeResult
	defer func() {
		h.mu.Lock()
		if res.seq == 0 && (res.err == nil || !errors.Is(res.err, context.Canceled)) {
			h.nextSeq++
			res.seq = h.nextSeq
		}
		call.res = res
		delete(h.inflight, key)
		if res.err == nil || !errors.Is(res.err, context.Canceled) {
			h.cache[key] = res
		}
		h.mu.Unlock()
		close(call.done)
	}()

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	case <-ctx.Done():
		res = probeResult{healthy: false, err: ctx.Err(), at: h.clock()}
		return false, 0, 0, ctx.Err()
	}

	delay, err := h.doProbe(ctx, node, probeURL, timeoutMS)
	h.mu.Lock()
	h.nextSeq++
	seq := h.nextSeq
	h.mu.Unlock()
	res = probeResult{
		healthy: err == nil && delay > 0,
		delayMS: delay,
		seq:     seq,
		err:     err,
		at:      h.clock(),
	}
	return res.healthy, res.delayMS, res.seq, res.err
}

type fallbackGroupState struct {
	spec                    fallbackspec.GroupSpec
	interval                time.Duration
	cooldown                time.Duration
	mode                    string
	primary                 string
	expectedNow             string
	actualNow               string
	activeIndex             int
	consecutiveFailures     int
	primaryRecoverSuccesses int
	recoverSuccesses        map[string]int
	lastSampleSeq           map[string]uint64
	lastProbeAt             time.Time
	lastProbeLatencyMS      int
	lastSwitchAt            time.Time
	lastReason              string
	nextProbeAt             time.Time
	degradedLogged          bool
}

func (st *fallbackGroupState) resetTracking() {
	st.consecutiveFailures = 0
	st.primaryRecoverSuccesses = 0
	clear(st.recoverSuccesses)
	clear(st.lastSampleSeq)
}

func (st *fallbackGroupState) consumeSample(member string, seq uint64) bool {
	if seq == 0 {
		return true
	}
	if st.lastSampleSeq == nil {
		st.lastSampleSeq = make(map[string]uint64, 4)
	}
	if st.lastSampleSeq[member] == seq {
		return false
	}
	st.lastSampleSeq[member] = seq
	return true
}

// FallbackController drives priority-ordered steady-IP failover for sing-box selector groups
// via the local Clash API.
type FallbackController struct {
	logs       *LogBuffer
	httpClient *http.Client
	clock      func() time.Time

	evalMu       sync.Mutex
	mu           sync.Mutex
	enabled      bool
	reason       string
	generation   uint64
	spec         *fallbackspec.Spec
	configSHA256 string
	clashBaseURL string
	clashSecret  string
	orderedTags  []string
	groups       map[string]*fallbackGroupState
	hub          *probeHub

	runCancel context.CancelFunc
	runDone   chan struct{}
	wakeCh    chan struct{}
}

func NewFallbackController(logs *LogBuffer) *FallbackController {
	return &FallbackController{
		logs: logs,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		clock:  time.Now,
		groups: make(map[string]*fallbackGroupState),
		wakeCh: make(chan struct{}, 1),
	}
}

// Apply stops any running loop and starts a new controller generation bound to spec and clashInfo.
// When resetForNewConfig is true (e.g. a new config_sha256 applied via /v1/apply), initial reconcile
// resets stale cache_file selections back to the primary member if primary is healthy.
func (c *FallbackController) Apply(parentCtx context.Context, spec *fallbackspec.Spec, configSHA256 string, clashInfo clashAPIInfo, resetForNewConfig bool) {
	c.Stop()

	if spec == nil || len(spec.Groups) == 0 {
		c.mu.Lock()
		c.enabled = false
		c.reason = "no_fallback_groups"
		c.spec = nil
		c.configSHA256 = configSHA256
		c.clashBaseURL = ""
		c.clashSecret = ""
		c.orderedTags = nil
		c.groups = make(map[string]*fallbackGroupState)
		c.hub = nil
		c.mu.Unlock()
		return
	}

	baseURL := normalizeClashBaseURL(clashInfo.Listen)
	if baseURL == "" {
		c.mu.Lock()
		c.enabled = false
		c.reason = "clash_api_disabled"
		c.spec = spec.Clone()
		c.configSHA256 = configSHA256
		c.clashBaseURL = ""
		c.clashSecret = ""
		c.orderedTags = nil
		c.groups = make(map[string]*fallbackGroupState)
		c.hub = nil
		c.mu.Unlock()
		if c.logs != nil {
			c.logs.Append("failover", "warn", "fallback controller disabled: clash_api is not configured")
		}
		return
	}

	cloned := spec.Clone()
	cloned.Normalize()
	orderIdx, err := cloned.TopologicalOrder()
	if err != nil {
		orderIdx = make([]int, len(cloned.Groups))
		for i := range cloned.Groups {
			orderIdx[i] = i
		}
	}
	now := c.clock()
	groups := make(map[string]*fallbackGroupState, len(orderIdx))
	tags := make([]string, 0, len(orderIdx))
	for _, idx := range orderIdx {
		g := cloned.Groups[idx]
		if len(g.Members) == 0 {
			continue
		}
		iv := time.Duration(g.IntervalSec) * time.Second
		if iv <= 0 {
			iv = time.Duration(fallbackspec.DefaultIntervalSec) * time.Second
		}
		cd := time.Duration(g.SwitchCooldownSec) * time.Second
		if cd <= 0 {
			cd = time.Duration(fallbackspec.DefaultSwitchCooldownSec) * time.Second
		}
		groups[g.Tag] = &fallbackGroupState{
			spec:             g,
			interval:         iv,
			cooldown:         cd,
			mode:             fallbackModeAuto,
			primary:          g.Members[0],
			expectedNow:      g.Members[0],
			activeIndex:      0,
			recoverSuccesses: make(map[string]int, len(g.Members)),
			lastSampleSeq:    make(map[string]uint64, len(g.Members)),
			lastReason:       "initialized",
			nextProbeAt:      now.Add(iv),
		}
		tags = append(tags, g.Tag)
	}
	if len(tags) == 0 {
		c.mu.Lock()
		c.enabled = false
		c.reason = "no_fallback_groups"
		c.spec = nil
		c.configSHA256 = configSHA256
		c.orderedTags = nil
		c.groups = make(map[string]*fallbackGroupState)
		c.hub = nil
		c.mu.Unlock()
		return
	}

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	runCtx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})

	c.mu.Lock()
	c.generation++
	c.enabled = true
	c.reason = ""
	c.spec = cloned
	c.configSHA256 = configSHA256
	c.clashBaseURL = baseURL
	c.clashSecret = clashInfo.Secret
	c.orderedTags = tags
	c.groups = groups
	c.hub = newProbeHub(defaultFallbackMaxConcurrency, c.clock, func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error) {
		return c.clashDelay(ctx, baseURL, clashInfo.Secret, node, probeURL, timeoutMS)
	})
	c.runCancel = cancel
	c.runDone = done
	c.mu.Unlock()

	go c.runLoop(runCtx, done, resetForNewConfig)
}

// Stop cancels the active controller loop and waits until its goroutine exits.
func (c *FallbackController) Stop() {
	c.mu.Lock()
	cancel := c.runCancel
	done := c.runDone
	c.runCancel = nil
	c.runDone = nil
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// StatusSnapshot returns a copy of the current controller status.
func (c *FallbackController) StatusSnapshot() FallbackStatusSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	snap := FallbackStatusSnapshot{
		Enabled:      c.enabled,
		Reason:       c.reason,
		ConfigSHA256: c.configSHA256,
		Groups:       make([]FallbackGroupStatus, 0, len(c.orderedTags)),
	}
	for _, tag := range c.orderedTags {
		st := c.groups[tag]
		if st == nil {
			continue
		}
		item := FallbackGroupStatus{
			Tag:                     st.spec.Tag,
			Kind:                    st.spec.Kind,
			Mode:                    st.mode,
			Primary:                 st.primary,
			ExpectedNow:             st.expectedNow,
			ActualNow:               st.actualNow,
			Interval:                fmt.Sprintf("%ds", st.spec.IntervalSec),
			AutoFailback:            st.spec.AutoFailback,
			ConsecutiveFailures:     st.consecutiveFailures,
			PrimaryRecoverSuccesses: st.primaryRecoverSuccesses,
			LastProbeLatencyMS:      st.lastProbeLatencyMS,
			LastReason:              st.lastReason,
		}
		if !st.lastProbeAt.IsZero() {
			item.LastProbeAt = st.lastProbeAt.UTC().Format(time.RFC3339)
		}
		if !st.lastSwitchAt.IsZero() {
			item.LastSwitchAt = st.lastSwitchAt.UTC().Format(time.RFC3339)
		}
		snap.Groups = append(snap.Groups, item)
	}
	return snap
}

// Resume exits manual_override for a specific group (or all overridden groups if groupTag is empty)
// and triggers an immediate evaluation cycle.
func (c *FallbackController) Resume(ctx context.Context, groupTag string) (int, error) {
	groupTag = strings.TrimSpace(groupTag)
	now := c.clock()

	c.mu.Lock()
	if !c.enabled {
		reason := c.reason
		c.mu.Unlock()
		return 0, fmt.Errorf("fallback controller is not enabled (%s)", reason)
	}
	var targets []*fallbackGroupState
	if groupTag != "" {
		st, ok := c.groups[groupTag]
		if !ok {
			c.mu.Unlock()
			return 0, fmt.Errorf("fallback group %q not found", groupTag)
		}
		targets = []*fallbackGroupState{st}
	} else {
		for _, tag := range c.orderedTags {
			if st := c.groups[tag]; st != nil && st.mode == fallbackModeManualOverride {
				targets = append(targets, st)
			}
		}
	}

	resumed := 0
	resumedTags := make([]string, 0, len(targets))
	gen := c.generation
	for _, st := range targets {
		st.mode = fallbackModeAuto
		if st.expectedNow != st.primary {
			st.mode = fallbackModeFailover
		}
		st.resetTracking()
		st.lastSwitchAt = time.Time{} // allow immediate failback on resume
		st.lastReason = "manual_resumed"
		st.nextProbeAt = now
		resumedTags = append(resumedTags, st.spec.Tag)
		resumed++
	}
	c.mu.Unlock()

	if resumed > 0 {
		if c.logs != nil {
			if groupTag != "" {
				c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q resumed to automatic failover", groupTag))
			} else {
				c.logs.Append("failover", "info", fmt.Sprintf("resumed %d fallback group(s) to automatic failover", resumed))
			}
		}
		// Run an immediate scoped pass for ONLY the resumed group(s) on the serialized evaluation path.
		if ctx != nil && ctx.Err() == nil {
			c.runForTags(ctx, gen, resumedTags)
		}
		c.signalWake()
	}
	return resumed, nil
}

func (c *FallbackController) signalWake() {
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

func (c *FallbackController) runLoop(ctx context.Context, done chan struct{}, resetForNewConfig bool) {
	defer close(done)

	c.reconcileInitial(ctx, resetForNewConfig)

	for {
		nextWait := c.timeUntilNextProbe()
		timer := time.NewTimer(nextWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-c.wakeCh:
			timer.Stop()
			c.runOnce(ctx, false)
		case <-timer.C:
			c.runOnce(ctx, false)
		}
	}
}

func (c *FallbackController) timeUntilNextProbe() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	minWait := 60 * time.Second
	for _, tag := range c.orderedTags {
		st := c.groups[tag]
		if st == nil {
			continue
		}
		wait := st.nextProbeAt.Sub(now)
		if wait <= 0 {
			return 5 * time.Millisecond
		}
		if wait < minWait {
			minWait = wait
		}
	}
	if minWait < 5*time.Millisecond {
		return 5 * time.Millisecond
	}
	return minWait
}

func (c *FallbackController) reconcileInitial(ctx context.Context, resetForNewConfig bool) {
	c.evalMu.Lock()
	defer c.evalMu.Unlock()

	// Wait briefly for Clash API to answer /proxies on startup.
	var proxies map[string]clashProxyEntry
	var err error
	deadline := c.clock().Add(3 * time.Second)
	for {
		if ctx.Err() != nil {
			return
		}
		proxies, err = c.fetchProxies(ctx)
		if err == nil {
			break
		}
		if !c.clock().Before(deadline) {
			if c.logs != nil {
				c.logs.Append("failover", "warn", fmt.Sprintf("initial fallback reconcile skipped: clash API unreachable (%v)", err))
			}
			return
		}
		timer := time.NewTimer(150 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	c.mu.Lock()
	tags := append([]string(nil), c.orderedTags...)
	baseURL := c.clashBaseURL
	secret := c.clashSecret
	c.mu.Unlock()

	for _, tag := range tags {
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		st := c.groups[tag]
		if st == nil {
			c.mu.Unlock()
			continue
		}
		spec := st.spec
		primary := st.primary
		c.mu.Unlock()

		entry, exists := proxies[tag]
		actualNow := ""
		if exists {
			actualNow = entry.Now
		}

		if resetForNewConfig {
			// New config applied: reset stale cache_file selection back to primary if primary is healthy.
			if actualNow != "" && actualNow != primary {
				healthy, delay, _, _ := c.probeMember(ctx, proxies, primary, spec)
				if healthy {
					if selErr := c.clashSelect(ctx, baseURL, secret, tag, primary); selErr == nil {
						actualNow = primary
						if c.logs != nil {
							c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q reset to primary %q after config apply (latency=%dms)", tag, primary, delay))
						}
					}
				} else {
					// Primary unhealthy at startup: pick first healthy member if any.
					selected := ""
					selectedIdx := 0
					for idx, member := range spec.Members {
						if idx == 0 {
							continue
						}
						if ok, _, _, _ := c.probeMember(ctx, proxies, member, spec); ok {
							selected = member
							selectedIdx = idx
							break
						}
					}
					if selected != "" {
						if selErr := c.clashSelect(ctx, baseURL, secret, tag, selected); selErr == nil {
							c.mu.Lock()
							st.mode = fallbackModeFailover
							st.expectedNow = selected
							st.actualNow = selected
							st.activeIndex = selectedIdx
							st.lastSwitchAt = c.clock()
							st.lastReason = "startup_primary_unhealthy"
							c.mu.Unlock()
							if c.logs != nil {
								c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q primary %q unhealthy at startup; switched to %q", tag, primary, selected))
							}
							continue
						}
					}
				}
			}
			c.mu.Lock()
			st.expectedNow = primary
			if actualNow != "" {
				st.actualNow = actualNow
			} else {
				st.actualNow = primary
			}
			st.activeIndex = 0
			st.mode = fallbackModeAuto
			st.lastReason = "reconciled_new_config"
			c.mu.Unlock()
			continue
		}

		// Same config restart/reload: align to current cache_file selection without forced reset.
		c.mu.Lock()
		if actualNow != "" {
			st.actualNow = actualNow
			st.expectedNow = actualNow
			idx := indexOfString(spec.Members, actualNow)
			st.activeIndex = idx
			if actualNow == primary {
				st.mode = fallbackModeAuto
				st.lastReason = "reconciled_primary"
			} else {
				st.mode = fallbackModeFailover
				st.lastReason = "reconciled_cached_backup"
			}
		} else {
			st.actualNow = primary
			st.expectedNow = primary
			st.activeIndex = 0
			st.mode = fallbackModeAuto
			st.lastReason = "reconciled_primary"
		}
		c.mu.Unlock()
	}
}

// runOnce evaluates all groups whose nextProbeAt <= now (or all groups if forceAll is true).
func (c *FallbackController) runOnce(ctx context.Context, forceAll bool) {
	if ctx.Err() != nil {
		return
	}
	c.evalMu.Lock()
	defer c.evalMu.Unlock()

	now := c.clock()

	c.mu.Lock()
	if !c.enabled || len(c.orderedTags) == 0 {
		c.mu.Unlock()
		return
	}
	gen := c.generation
	dueTags := make([]string, 0, len(c.orderedTags))
	for _, tag := range c.orderedTags {
		st := c.groups[tag]
		if st == nil {
			continue
		}
		if forceAll || !st.nextProbeAt.After(now) {
			dueTags = append(dueTags, tag)
		}
	}
	c.mu.Unlock()

	c.evaluateTagsLocked(ctx, gen, dueTags)
}

// runForTags evaluates only the specified target tags (preserving unrelated groups' state and schedule).
func (c *FallbackController) runForTags(ctx context.Context, expectedGen uint64, tags []string) {
	if ctx.Err() != nil || len(tags) == 0 {
		return
	}
	c.evalMu.Lock()
	defer c.evalMu.Unlock()

	c.evaluateTagsLocked(ctx, expectedGen, tags)
}

func (c *FallbackController) evaluateTagsLocked(ctx context.Context, expectedGen uint64, tags []string) {
	if len(tags) == 0 || ctx.Err() != nil {
		return
	}

	c.mu.Lock()
	if !c.enabled || (expectedGen != 0 && c.generation != expectedGen) {
		c.mu.Unlock()
		return
	}
	activeTags := make([]string, 0, len(tags))
	for _, tag := range tags {
		if c.groups[tag] != nil {
			activeTags = append(activeTags, tag)
		}
	}
	c.mu.Unlock()

	if len(activeTags) == 0 {
		return
	}

	proxies, err := c.fetchProxies(ctx)
	if err != nil {
		// Clash API temporarily unreachable (e.g. during reload); reschedule only evaluated tags without mutating state.
		c.mu.Lock()
		if c.enabled && (expectedGen == 0 || c.generation == expectedGen) {
			for _, tag := range activeTags {
				if st := c.groups[tag]; st != nil {
					st.nextProbeAt = c.clock().Add(st.interval)
				}
			}
		}
		c.mu.Unlock()
		return
	}

	for _, tag := range activeTags {
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		stale := !c.enabled || (expectedGen != 0 && c.generation != expectedGen) || c.groups[tag] == nil
		c.mu.Unlock()
		if stale {
			return
		}
		c.evaluateGroup(ctx, proxies, tag)
	}
}

func (c *FallbackController) evaluateGroup(ctx context.Context, proxies map[string]clashProxyEntry, tag string) {
	c.mu.Lock()
	st := c.groups[tag]
	if st == nil {
		c.mu.Unlock()
		return
	}
	spec := st.spec
	baseURL := c.clashBaseURL
	secret := c.clashSecret
	expectedNow := st.expectedNow
	mode := st.mode
	primary := st.primary
	c.mu.Unlock()

	now := c.clock()
	defer func() {
		c.mu.Lock()
		if cur := c.groups[tag]; cur != nil {
			cur.nextProbeAt = c.clock().Add(cur.interval)
		}
		c.mu.Unlock()
	}()

	entry, exists := proxies[tag]
	if !exists {
		return
	}
	actualNow := entry.Now

	// Step 1: Detect external/manual selector override via Clash API.
	if actualNow != "" && expectedNow != "" && actualNow != expectedNow {
		if spec.ManualOverrideMode == fallbackspec.ManualOverrideStrict {
			if err := c.clashSelect(ctx, baseURL, secret, tag, expectedNow); err == nil {
				actualNow = expectedNow
				if c.logs != nil {
					c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q strict mode restored %q", tag, expectedNow))
				}
			}
		} else {
			c.mu.Lock()
			st.mode = fallbackModeManualOverride
			st.expectedNow = actualNow
			st.actualNow = actualNow
			st.activeIndex = indexOfString(spec.Members, actualNow)
			st.resetTracking()
			st.lastReason = "manual_override"
			c.mu.Unlock()
			mode = fallbackModeManualOverride
			expectedNow = actualNow
			if c.logs != nil {
				c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q manual override detected -> %q (rescue mode active)", tag, actualNow))
			}
		}
	} else if actualNow != "" {
		c.mu.Lock()
		st.actualNow = actualNow
		c.mu.Unlock()
	}

	target := expectedNow
	if target == "" {
		target = primary
	}

	// Single-member or empty boundary: probe for observability, never thrash.
	if len(spec.Members) <= 1 {
		healthy, delay, seq, _ := c.probeMember(ctx, proxies, target, spec)
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(target, seq)
			st.mode = fallbackModeAuto
			st.consecutiveFailures = 0
			st.degradedLogged = false
			st.lastReason = "primary_healthy"
		} else if st.consumeSample(target, seq) {
			st.consecutiveFailures++
			if st.consecutiveFailures >= spec.MaxFailedTimes {
				st.mode = fallbackModeDegraded
				st.lastReason = "all_members_unhealthy"
				if !st.degradedLogged {
					st.degradedLogged = true
					if c.logs != nil {
						c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q degraded: only member %q is unhealthy", tag, target))
					}
				}
			}
		}
		c.mu.Unlock()
		return
	}

	switch mode {
	case fallbackModeAuto:
		healthy, delay, seq, _ := c.probeMember(ctx, proxies, primary, spec)
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(primary, seq)
			st.consecutiveFailures = 0
			st.degradedLogged = false
			st.lastReason = "primary_healthy"
			c.mu.Unlock()
			return
		}
		if !st.consumeSample(primary, seq) {
			c.mu.Unlock()
			return
		}
		st.consecutiveFailures++
		fails := st.consecutiveFailures
		c.mu.Unlock()

		if fails == 1 && len(spec.Members) > 1 {
			// Pre-warm next candidate cache on first primary failure.
			_, _, _, _ = c.probeMember(ctx, proxies, spec.Members[1], spec)
		}
		if fails < spec.MaxFailedTimes {
			c.mu.Lock()
			st.lastReason = fmt.Sprintf("primary_probe_failed_%d_of_%d", fails, spec.MaxFailedTimes)
			c.mu.Unlock()
			return
		}

		// Failover immediately (never blocked by switch_cooldown).
		c.failoverToNextHealthy(ctx, proxies, st, baseURL, secret, primary, "primary_failed")

	case fallbackModeFailover:
		// 1. Check debounced priority failback across all higher-priority candidates (0..curIdx-1)
		// when auto_failback is enabled.
		curIdx := indexOfString(spec.Members, target)
		if curIdx < 0 {
			curIdx = len(spec.Members)
		}
		if spec.AutoFailback && curIdx > 0 {
			for idx := 0; idx < curIdx; idx++ {
				cand := spec.Members[idx]
				cHealthy, cDelay, cSeq, _ := c.probeMember(ctx, proxies, cand, spec)
				c.mu.Lock()
				if st.recoverSuccesses == nil {
					st.recoverSuccesses = make(map[string]int, len(spec.Members))
				}
				if cHealthy {
					if st.consumeSample(cand, cSeq) {
						st.recoverSuccesses[cand]++
					}
				} else {
					st.consumeSample(cand, cSeq)
					st.recoverSuccesses[cand] = 0
				}
				st.primaryRecoverSuccesses = st.recoverSuccesses[primary]
				recCount := st.recoverSuccesses[cand]
				cooldownOK := st.lastSwitchAt.IsZero() || now.Sub(st.lastSwitchAt) >= st.cooldown
				c.mu.Unlock()

				if cHealthy && recCount >= spec.RecoverSuccessTimes && cooldownOK {
					if err := c.clashSelect(ctx, baseURL, secret, tag, cand); err == nil {
						newMode := fallbackModeFailover
						reason := "higher_priority_backup_recovered"
						if idx == 0 {
							newMode = fallbackModeAuto
							reason = "primary_recovered"
						}
						c.mu.Lock()
						st.mode = newMode
						st.expectedNow = cand
						st.actualNow = cand
						st.activeIndex = idx
						st.resetTracking()
						st.lastProbeAt = now
						st.lastProbeLatencyMS = cDelay
						st.lastSwitchAt = now
						st.degradedLogged = false
						st.lastReason = reason
						c.mu.Unlock()
						if c.logs != nil {
							if idx == 0 {
								c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q recovered to primary %q (latency=%dms)", tag, cand, cDelay))
							} else {
								c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q recovered to higher-priority backup %q (latency=%dms)", tag, cand, cDelay))
							}
						}
						return
					}
				}
			}
		}

		// 2. Check current active backup health.
		healthy, delay, seq, _ := c.probeMember(ctx, proxies, target, spec)
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(target, seq)
			st.consecutiveFailures = 0
			c.mu.Unlock()
			return
		}
		if !st.consumeSample(target, seq) {
			c.mu.Unlock()
			return
		}
		st.consecutiveFailures++
		fails := st.consecutiveFailures
		c.mu.Unlock()

		if fails >= spec.MaxFailedTimes {
			c.failoverToNextHealthy(ctx, proxies, st, baseURL, secret, target, "backup_failed")
		}

	case fallbackModeManualOverride:
		// Rescue mode: do not auto-failback, but continue monitoring overridden target.
		healthy, delay, seq, _ := c.probeMember(ctx, proxies, target, spec)
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(target, seq)
			st.consecutiveFailures = 0
			c.mu.Unlock()
			return
		}
		if !st.consumeSample(target, seq) {
			c.mu.Unlock()
			return
		}
		st.consecutiveFailures++
		fails := st.consecutiveFailures
		c.mu.Unlock()

		if fails >= spec.MaxFailedTimes {
			c.failoverToNextHealthy(ctx, proxies, st, baseURL, secret, target, "manual_override_rescue")
		}

	case fallbackModeDegraded:
		// All members were unhealthy; scan in priority order and recover to first healthy member.
		for idx, member := range spec.Members {
			healthy, delay, _, _ := c.probeMember(ctx, proxies, member, spec)
			if !healthy {
				continue
			}
			if err := c.clashSelect(ctx, baseURL, secret, tag, member); err != nil {
				return
			}
			newMode := fallbackModeFailover
			reason := "recovered_to_backup"
			if idx == 0 {
				newMode = fallbackModeAuto
				reason = "recovered_from_degraded"
			}
			c.mu.Lock()
			st.mode = newMode
			st.expectedNow = member
			st.actualNow = member
			st.activeIndex = idx
			st.resetTracking()
			st.lastProbeAt = now
			st.lastProbeLatencyMS = delay
			st.lastSwitchAt = now
			st.degradedLogged = false
			st.lastReason = reason
			c.mu.Unlock()
			if c.logs != nil {
				c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q recovered from degraded -> %q (latency=%dms)", tag, member, delay))
			}
			return
		}
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = 0
		st.lastReason = "all_members_unhealthy"
		c.mu.Unlock()
	}
}

func (c *FallbackController) failoverToNextHealthy(
	ctx context.Context,
	proxies map[string]clashProxyEntry,
	st *fallbackGroupState,
	baseURL, secret, failedMember, reason string,
) {
	spec := st.spec
	now := c.clock()
	for idx, cand := range spec.Members {
		if cand == failedMember {
			continue
		}
		healthy, delay, _, _ := c.probeMember(ctx, proxies, cand, spec)
		if !healthy {
			continue
		}
		if err := c.clashSelect(ctx, baseURL, secret, spec.Tag, cand); err != nil {
			if c.logs != nil {
				c.logs.Append("failover", "error", fmt.Sprintf("fallback group %q failed to switch to %q: %v", spec.Tag, cand, err))
			}
			return
		}
		newMode := fallbackModeFailover
		if idx == 0 {
			newMode = fallbackModeAuto
		}
		c.mu.Lock()
		st.mode = newMode
		st.expectedNow = cand
		st.actualNow = cand
		st.activeIndex = idx
		st.resetTracking()
		st.lastProbeLatencyMS = delay
		st.lastSwitchAt = now
		st.degradedLogged = false
		st.lastReason = reason
		c.mu.Unlock()
		if c.logs != nil {
			c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q switched %q -> %q (reason=%s, latency=%dms)", spec.Tag, failedMember, cand, reason, delay))
		}
		return
	}

	c.mu.Lock()
	st.mode = fallbackModeDegraded
	st.lastReason = "all_members_unhealthy"
	shouldLog := !st.degradedLogged
	st.degradedLogged = true
	c.mu.Unlock()
	if shouldLog && c.logs != nil {
		c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q entered degraded state: all %d members unhealthy", spec.Tag, len(spec.Members)))
	}
}

func isBuiltInAlwaysHealthy(tag string) bool {
	switch strings.TrimSpace(tag) {
	case "direct", "DIRECT", "🎯 全球直连", "block", "REJECT":
		return true
	default:
		return false
	}
}

func (c *FallbackController) probeMember(ctx context.Context, proxies map[string]clashProxyEntry, member string, spec fallbackspec.GroupSpec) (bool, int, uint64, error) {
	if isBuiltInAlwaysHealthy(member) {
		return true, 0, 0, nil
	}

	// Child managed fallback group inherits aggregate health (evaluated first via topological order).
	c.mu.Lock()
	child, isManaged := c.groups[member]
	var childHealthy bool
	var childDelay int
	if isManaged && child != nil {
		childHealthy = child.mode != fallbackModeDegraded
		childDelay = child.lastProbeLatencyMS
	}
	hub := c.hub
	c.mu.Unlock()
	if isManaged {
		return childHealthy, childDelay, 0, nil
	}

	// Resolve nested selector/urltest chains to their active leaf node with cycle guard.
	leaf := resolveLeafProxy(proxies, member)
	if isBuiltInAlwaysHealthy(leaf) {
		return true, 0, 0, nil
	}
	if hub == nil {
		return false, 0, 0, errors.New("probe hub not initialized")
	}

	iv := time.Duration(spec.IntervalSec) * time.Second
	if iv <= 0 {
		iv = time.Duration(fallbackspec.DefaultIntervalSec) * time.Second
	}
	ttl := iv / 2
	if ttl > 10*time.Second {
		ttl = 10 * time.Second
	}
	if ttl < 50*time.Millisecond {
		ttl = 50 * time.Millisecond
	}
	return hub.Probe(ctx, leaf, spec.URL, spec.TimeoutMs, ttl)
}

func resolveLeafProxy(proxies map[string]clashProxyEntry, start string) string {
	cur := start
	visited := make(map[string]bool, 4)
	for hop := 0; hop < maxProxyChainHops; hop++ {
		if visited[cur] {
			return cur
		}
		visited[cur] = true
		entry, ok := proxies[cur]
		if !ok || strings.TrimSpace(entry.Now) == "" {
			return cur
		}
		cur = entry.Now
	}
	return cur
}

func (c *FallbackController) fetchProxies(ctx context.Context) (map[string]clashProxyEntry, error) {
	c.mu.Lock()
	baseURL := c.clashBaseURL
	secret := c.clashSecret
	c.mu.Unlock()
	if baseURL == "" {
		return nil, errors.New("clash API disabled")
	}

	reqCtx, cancel := context.WithTimeout(ctx, fallbackSnapshotTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/proxies", nil)
	if err != nil {
		return nil, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("clash API GET /proxies returned HTTP %d", resp.StatusCode)
	}
	var payload clashProxiesResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Proxies, nil
}

func (c *FallbackController) clashDelay(ctx context.Context, baseURL, secret, node, probeURL string, timeoutMS int) (int, error) {
	if timeoutMS <= 0 {
		timeoutMS = fallbackspec.DefaultTimeoutMs
	}
	reqTimeout := time.Duration(timeoutMS)*time.Millisecond + 2500*time.Millisecond
	reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
	defer cancel()

	q := url.Values{}
	q.Set("url", probeURL)
	q.Set("timeout", fmt.Sprintf("%d", timeoutMS))
	endpoint := baseURL + "/proxies/" + url.PathEscape(node) + "/delay?" + q.Encode()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("delay probe HTTP %d", resp.StatusCode)
	}
	var body clashDelayResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return 0, err
	}
	if body.Delay <= 0 {
		return 0, errors.New("delay probe returned non-positive latency")
	}
	return body.Delay, nil
}

func (c *FallbackController) clashSelect(ctx context.Context, baseURL, secret, groupTag, member string) error {
	reqCtx, cancel := context.WithTimeout(ctx, fallbackSwitchTimeout)
	defer cancel()

	payload, err := json.Marshal(map[string]string{"name": member})
	if err != nil {
		return err
	}
	endpoint := baseURL + "/proxies/" + url.PathEscape(groupTag)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clash API PUT /proxies/%s returned HTTP %d", groupTag, resp.StatusCode)
	}
	return nil
}

func normalizeClashBaseURL(listen string) string {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return ""
	}
	if strings.HasPrefix(listen, "http://") || strings.HasPrefix(listen, "https://") {
		return strings.TrimRight(listen, "/")
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func indexOfString(items []string, target string) int {
	for i, s := range items {
		if s == target {
			return i
		}
	}
	return -1
}

// loadFallbackSpec reads a persisted fallback spec JSON file if it exists and matches expectedConfigSHA.
func loadFallbackSpec(path, expectedConfigSHA string) *fallbackspec.Spec {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var spec fallbackspec.Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil
	}
	spec.Normalize()
	if err := spec.Validate(); err != nil {
		return nil
	}
	if expectedConfigSHA != "" && spec.ConfigSHA256 != "" && !strings.EqualFold(spec.ConfigSHA256, expectedConfigSHA) {
		return nil
	}
	return &spec
}

// writeFallbackSpec atomically persists a fallback spec JSON (0600) or removes the file when spec is nil.
func writeFallbackSpec(path string, spec *fallbackspec.Spec) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if spec == nil || len(spec.Groups) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	encoded, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, encoded, 0o600)
}
