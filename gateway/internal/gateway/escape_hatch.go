package gateway

import (
	"context"
	"maps"
	"time"
)

type escapeHatch struct {
	kind, reason, since string
	done                chan struct{}
}

func (s *Supervisor) InEscapeHatch() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.escape != nil
}

func (s *Supervisor) EscapeHatchSnapshot() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.safetyLocked()
}

func (s *Supervisor) safetyLocked() map[string]any {
	m := map[string]any{
		"escape_hatch":     s.escape != nil,
		"lkg_env_fallback": s.cfg.LKGEnvFallback,
	}
	if s.cfg.LKGEnvFallback {
		m["lkg_env_missing_fields"] = s.cfg.LKGEnvMissingFields
		m["lkg_env_saved_at"] = s.cfg.LKGEnvSavedAt
	}
	if e := s.escape; e != nil {
		m["escape_hatch_kind"] = e.kind
		m["escape_hatch_reason"] = e.reason
		m["escape_hatch_since"] = e.since
		if s.dns != nil {
			m["escape_hatch_upstreams"] = escapeUpstreams(s.dns.currentUpstreams())
		}
	}
	return m
}

// Enter and exit are serialized with maintenance by applyMu or startup.
func (s *Supervisor) EnterEscapeHatch(kind string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.DNS.Enabled || s.escape != nil || s.stopped {
		return
	}
	s.cancelRestartLocked()
	e := &escapeHatch{kind: kind, reason: s.logs.Redact(err.Error()), since: time.Now().UTC().Format(time.RFC3339), done: make(chan struct{})}
	s.escape = e
	if s.dns != nil {
		s.dns.SetEscapeHatch(true)
	}
	s.logs.Append("agent", "error", "DNS escape hatch ("+kind+"): "+e.reason)
	go s.recoverLoop(e)
}

func (s *Supervisor) ExitEscapeHatch() {
	s.mu.Lock()
	if s.escape == nil || s.stopped || !s.running {
		s.mu.Unlock()
		return
	}
	if s.dns != nil {
		s.dns.SetEscapeHatch(false)
	}
	close(s.escape.done)
	s.escape = nil
	s.consecutiveCrashes = 0
	s.mu.Unlock()
	s.logs.Append("agent", "info", "gateway recovered; restored primary DNS")
	s.StartDataplaneWatcher()
	s.saveHealthyEnv()
}

func (s *Supervisor) saveHealthyEnv() {
	s.mu.Lock()
	healthy := s.running && !s.stopped && s.escape == nil && (!s.cfg.DNS.Enabled || s.dns != nil && s.dns.running.Load())
	s.mu.Unlock()
	if healthy {
		if err := s.cfg.saveLKGEnv(); err != nil {
			s.logs.Append("agent", "warn", "save lkg-env.json: "+err.Error())
		}
	}
}

// Hold applyMu until the operation has committed or unwound. A failed
// candidate must never leave partially installed interception rules behind.
func (s *Supervisor) prepareRecovery(ctx context.Context, automatic bool) error {
	dp := s.dataplane
	if automatic && dp != nil {
		hook := *dp
		hook.EnvOverrides = map[string]string{}
		maps.Copy(hook.EnvOverrides, dp.EnvOverrides)
		hook.EnvOverrides["GATEWAY_PBR_READY_RETRIES"] = "0"
		dp = &hook
	}
	return dp.Run(ctx, "apply")
}

func (s *Supervisor) unwindIfEscaped() {
	if s.InEscapeHatch() {
		s.unwindFailedStart()
	}
}

func (s *Supervisor) recoverLoop(e *escapeHatch) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.lifecycle.Done():
			return
		case <-e.done:
			return
		case <-ticker.C:
			if !s.applyMu.TryLock() {
				continue
			}
			select {
			case <-e.done:
				s.applyMu.Unlock()
				return
			default:
			}
			if s.lifecycle.Err() == nil {
				res, _ := s.reloadLocked(s.lifecycle, s.cfg.VerifyTimeout, true)
				if res.Error != nil {
					s.logs.Append("agent", "warn", "DNS escape hatch retry: "+*res.Error)
				}
			}
			s.applyMu.Unlock()
		}
	}
}
