package gateway

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFailClosedRevocationStopLatchPreventsAutoRestartAndRecoversOnCleanApply(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestFile(t, certPath, "-----BEGIN CERTIFICATE-----\nSYNTH\n-----END CERTIFICATE-----\n", 0o600)
	writeTestFile(t, keyPath, "-----BEGIN PRIVATE KEY-----\nSYNTH\n-----END PRIVATE KEY-----\n", 0o600)

	raCfg := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-latch1", "password": "SYNTH_LATCH_PASS_1"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)
	cleanCfg := `{"inbounds":[{"type":"tproxy","tag":"tproxy-in","listen":"::","listen_port":7895}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`

	// 1. Apply managed config with active user ra-u-latch1.
	resp, app1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           raCfg,
		"generation":            "gen-20270101010101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
	})
	if resp.StatusCode != http.StatusOK || app1["ok"] != true {
		t.Fatalf("initial managed apply failed (%d): %v", resp.StatusCode, app1)
	}
	if sup.CurrentPID() == 0 {
		t.Fatal("expected running sing-box PID after initial apply")
	}

	// 2. Delete both active config.json and config.json.lkg so ApplyConfigWithOptions enters
	//    setManagedPause(true), fails at backupActive (500), triggers fail-closed hard stop
	//    via unified defer, and THEN executes setManagedPause(false).
	if err := os.Remove(srv.cfg.ConfigPath); err != nil {
		t.Fatalf("remove active config: %v", err)
	}
	_ = os.Remove(srv.cfg.LKGPath())

	resp, appFail := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cleanCfg,
		"generation":            "gen-20270101010102-22222222",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-latch1"},
		"verify_timeout_sec":    3,
	})
	if resp.StatusCode != http.StatusInternalServerError || appFail["ok"] != false {
		t.Fatalf("expected 500 backupActive failure, got (%d): %v", resp.StatusCode, appFail)
	}
	if pidGot, _ := appFail["pid"].(float64); pidGot != 0 {
		t.Fatalf("expected refreshed response pid=0 after fail-closed eviction, got %v", appFail)
	}
	if sup.CurrentPID() != 0 {
		t.Fatalf("expected sing-box stopped (PID=0) after fail-closed eviction, got %d", sup.CurrentPID())
	}

	sup.mu.Lock()
	latched := sup.revocationStopped
	timerSet := sup.restartTimer != nil
	restartsBefore := sup.restarts
	sup.mu.Unlock()
	if !latched {
		t.Fatal("expected revocationStopped latch to be true after hard fail-closed stop")
	}
	if timerSet {
		t.Fatal("expected restartTimer to be nil when revocationStopped is latched")
	}

	// Status & health endpoints must report unready / RA_LIVE_REVOCATION_STOPPED.
	_, st := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if st["singbox_running"] != false || st["ready"] != false || st["error_code"] != "RA_LIVE_REVOCATION_STOPPED" {
		t.Fatalf("unexpected remote-access status while revocation-stopped: %v", st)
	}
	_, health := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/health", token, nil)
	if health["ok"] != false || health["status"] != "degraded" {
		t.Fatalf("unexpected health while revocation-stopped: %v", health)
	}

	// Direct Start() and unpausing MUST refuse to restart sing-box while latched.
	if err := sup.Start(); err == nil {
		t.Fatal("expected Supervisor.Start() to fail while revocationStopped is latched")
	}
	sup.setManagedPause(false)

	// Wait beyond the 500ms initial auto-restart backoff window to prove zero auto-restart occurs.
	time.Sleep(850 * time.Millisecond)
	sup.mu.Lock()
	runningAfterWait := sup.running
	pidAfterWait := sup.pid
	restartsAfterWait := sup.restarts
	timerAfterWait := sup.restartTimer != nil
	sup.mu.Unlock()
	if runningAfterWait || pidAfterWait != 0 || restartsAfterWait != restartsBefore || timerAfterWait {
		t.Fatalf("revocation-stopped sing-box unexpectedly restarted or scheduled restart (running=%v pid=%d restarts=%d->%d timer=%v)",
			runningAfterWait, pidAfterWait, restartsBefore, restartsAfterWait, timerAfterWait)
	}

	// 3. Subsequent clean apply (no revoked users) must recover cleanly even without prior LKG,
	//    clear revocationStopped, and re-enable normal crash auto-restart.
	resp, appRecover := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":        cleanCfg,
		"commit_sha":         "clean-recovery-1",
		"verify_timeout_sec": 3,
	})
	if resp.StatusCode != http.StatusOK || appRecover["ok"] != true {
		t.Fatalf("clean recovery apply failed (%d): %v", resp.StatusCode, appRecover)
	}
	pidRecovered := sup.CurrentPID()
	if pidRecovered == 0 {
		t.Fatal("expected running PID after clean recovery apply")
	}
	sup.mu.Lock()
	latchedAfterRecover := sup.revocationStopped
	proc := sup.cmd.Process
	sup.mu.Unlock()
	if latchedAfterRecover {
		t.Fatal("expected revocationStopped cleared after clean recovery apply")
	}
	_, stRecovered := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if stRecovered["singbox_running"] != true || stRecovered["ready"] != true || stRecovered["error_code"] != nil && stRecovered["error_code"] != "" {
		t.Fatalf("expected ready status after clean recovery, got: %v", stRecovered)
	}

	// Verify normal crash auto-restart is restored for the clean config.
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill recovered process: %v", err)
	}
	waitUntil(t, func() bool {
		sup.mu.Lock()
		defer sup.mu.Unlock()
		return sup.running && sup.pid != 0 && sup.pid != pidRecovered
	})
}

func TestCertActivationFailurePathsEnforceLiveRevocation(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "ra-revoke-cert.example.test"

	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0

	cert1 := ca.issueLeaf(t, 9101, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	cert2 := ca.issueLeaf(t, 9102, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	stageCert := func(b testCertBundle, srcGen string) string {
		t.Helper()
		resp, st := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
			"fqdn":              fqdn,
			"chain_pem":         string(b.chainPEM),
			"key_pem":           string(b.keyPEM),
			"source_generation": srcGen,
		})
		if resp.StatusCode != http.StatusOK || st["ok"] != true {
			t.Fatalf("stage-managed failed (%d): %v", resp.StatusCode, st)
		}
		return st["candidate_generation"].(string)
	}

	activeChain := sup.cfg.TLSActiveChainPath()
	activeKey := sup.cfg.TLSActiveKeyPath()
	makeManagedCfg := func(user string) string {
		return fmt.Sprintf(`{
			"inbounds": [
				{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
				{
					"type": "trojan",
					"tag": "ra-main",
					"listen": "192.0.2.20",
					"listen_port": 24541,
					"users": [{"name": %q, "password": "SYNTH_CERT_REV_PASS"}],
					"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
				}
			],
			"outbounds": [{"type": "direct", "tag": "direct"}],
			"route": {"final": "direct"}
		}`, user, activeChain, activeKey)
	}
	cleanCfg := `{"inbounds":[{"type":"tproxy","tag":"tproxy-in","listen":"::","listen_port":7895}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`

	// Seed a clean baseline so a valid LKG exists when needed.
	resp, seed := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":        cleanCfg,
		"commit_sha":         "seed-clean",
		"verify_timeout_sec": 3,
	})
	if resp.StatusCode != http.StatusOK || seed["ok"] != true {
		t.Fatalf("seed clean apply failed: %v", seed)
	}

	// Subtest 1: RA_CERT_BINDING_REQUIRED (422) after setManagedPause(true) must evict revoked user (degraded).
	gen1 := stageCert(cert1, "acme-prod-20270101020101-11111111")
	resp, app1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeManagedCfg("ra-u-cert-req"),
		"generation":            "gen-20270101020101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        gen1,
			"source_generation": "acme-prod-20270101020101-11111111",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusOK || app1["ok"] != true {
		t.Fatalf("apply with cert1 failed (%d): %v", resp.StatusCode, app1)
	}

	// Send apply revoking ra-u-cert-req with valid staged generation but EMPTY fqdn ->
	// passes ValidateConfigWithBinding, enters setManagedPause(true), fails at RA_CERT_BINDING_REQUIRED (422).
	resp, failReq := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeManagedCfg("ra-u-cert-other"),
		"generation":            "gen-20270101020102-22222222",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-cert-req"},
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":       "managed",
			"generation": gen1,
			"fqdn":       "",
		},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity || failReq["error_code"] != "RA_CERT_BINDING_REQUIRED" {
		t.Fatalf("expected 422 RA_CERT_BINDING_REQUIRED, got (%d): %v", resp.StatusCode, failReq)
	}
	diskAfterReq, err := os.ReadFile(srv.cfg.ConfigPath)
	if err != nil {
		t.Fatalf("read disk config after degraded eviction: %v", err)
	}
	if bytes.Contains(diskAfterReq, []byte("ra-u-cert-req")) || bytes.Contains(diskAfterReq, []byte("ra-main")) {
		t.Fatalf("revoked user ra-u-cert-req was NOT evicted on RA_CERT_BINDING_REQUIRED!")
	}
	_, stReq := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if stReq["managed_enabled"] != false || stReq["error_code"] != "RA_LIVE_REVOCATION_DEGRADED" {
		t.Fatalf("expected RA_LIVE_REVOCATION_DEGRADED after RA_CERT_BINDING_REQUIRED eviction, got: %v", stReq)
	}

	// Subtest 2: RA_CERT_INTENT_PENDING (409) with drifted/deleted disk config ->
	// hard fail-closed stop (RA_LIVE_REVOCATION_STOPPED) and zero auto-restart!
	// First establish clean LKG, then apply managed config with ra-u-cert-intent.
	resp, _ = doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":        cleanCfg,
		"commit_sha":         "clean-before-intent",
		"verify_timeout_sec": 3,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clean apply before subtest 2 failed (%d)", resp.StatusCode)
	}
	gen2 := stageCert(cert2, "acme-prod-20270101020201-33333333")
	resp, app2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeManagedCfg("ra-u-cert-intent"),
		"generation":            "gen-20270101020201-33333333",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        gen2,
			"source_generation": "acme-prod-20270101020201-33333333",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusOK || app2["ok"] != true {
		t.Fatalf("apply with cert2 failed (%d): %v", resp.StatusCode, app2)
	}

	// Delete disk ConfigPath (LKG is still clean-before-intent so backupActive succeeds) and plant pending intent.
	if err := os.Remove(srv.cfg.ConfigPath); err != nil {
		t.Fatalf("remove active config: %v", err)
	}
	intentPath := sup.certManager.activeInstallIntentPath()
	writeTestFile(t, intentPath, `{"schema_version":1,"operation":"refresh","new_cert_gen":"cert-20270101020299-99999999"}`, 0o600)

	resp, failIntent := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeManagedCfg("ra-u-cert-next"),
		"generation":            "gen-20270101020202-44444444",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-cert-intent"},
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        gen2,
			"source_generation": "acme-prod-20270101020201-33333333",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusConflict || failIntent["error_code"] != "RA_CERT_INTENT_PENDING" {
		t.Fatalf("expected 409 RA_CERT_INTENT_PENDING, got (%d): %v", resp.StatusCode, failIntent)
	}
	if pidGot, _ := failIntent["pid"].(float64); pidGot != 0 {
		t.Fatalf("expected response pid=0 after hard fail-closed stop on RA_CERT_INTENT_PENDING, got %v", failIntent)
	}
	if sup.CurrentPID() != 0 {
		t.Fatalf("revoked user ra-u-cert-intent was NOT stopped on RA_CERT_INTENT_PENDING (pid=%d)", sup.CurrentPID())
	}
	time.Sleep(850 * time.Millisecond)
	if sup.CurrentPID() != 0 {
		t.Fatalf("fail-closed stopped process unexpectedly auto-restarted (pid=%d)", sup.CurrentPID())
	}
	_, stIntent := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if stIntent["singbox_running"] != false || stIntent["ready"] != false || stIntent["error_code"] != "RA_LIVE_REVOCATION_STOPPED" {
		t.Fatalf("expected RA_LIVE_REVOCATION_STOPPED after hard stop, got: %v", stIntent)
	}

	// Clean up planted intent and verify Subtest 3: RA_CERT_INSTALL_FAILED (500) evicts revoked user.
	_ = os.Remove(intentPath)
	resp, app3 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeManagedCfg("ra-u-cert-instfail"),
		"generation":            "gen-20270101020301-55555555",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        gen1,
			"source_generation": "acme-prod-20270101020101-11111111",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusOK || app3["ok"] != true {
		t.Fatalf("apply for subtest 3 failed (%d): %v", resp.StatusCode, app3)
	}

	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == activeChain {
			return errors.New("injected active chain write failure")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	resp, failInst := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeManagedCfg("ra-u-cert-instnext"),
		"generation":            "gen-20270101020302-66666666",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-cert-instfail"},
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        gen2,
			"source_generation": "acme-prod-20270101020201-33333333",
			"fqdn":              fqdn,
		},
	})
	sup.certManager.writeFileFn = nil
	if resp.StatusCode != http.StatusInternalServerError || failInst["error_code"] != "RA_CERT_INSTALL_FAILED" {
		t.Fatalf("expected 500 RA_CERT_INSTALL_FAILED, got (%d): %v", resp.StatusCode, failInst)
	}
	diskAfterInst, err := os.ReadFile(srv.cfg.ConfigPath)
	if err != nil {
		t.Fatalf("read disk config after RA_CERT_INSTALL_FAILED: %v", err)
	}
	if bytes.Contains(diskAfterInst, []byte("ra-u-cert-instfail")) || bytes.Contains(diskAfterInst, []byte("ra-main")) {
		t.Fatalf("revoked user ra-u-cert-instfail was NOT evicted on RA_CERT_INSTALL_FAILED!")
	}
	sup.mu.Lock()
	runningUsers := append([]string(nil), sup.runningManagedUsers...)
	sup.mu.Unlock()
	for _, u := range runningUsers {
		if u == "ra-u-cert-instfail" {
			t.Fatalf("running process still serves revoked user ra-u-cert-instfail!")
		}
	}
}

func TestStep6AutoRollbackBlockedLKGFailClosedStop(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeTestFile(t, certPath, "CERT\n", 0o600)
	writeTestFile(t, keyPath, "KEY\n", 0o600)

	raCfg := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.30",
				"listen_port": 24443,
				"users": [{"name": "ra-u-step6", "password": "SYNTH_STEP6_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)

	resp, app1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           raCfg,
		"generation":            "gen-20270101030101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
	})
	if resp.StatusCode != http.StatusOK || app1["ok"] != true {
		t.Fatalf("apply v1 failed (%d): %v", resp.StatusCode, app1)
	}

	// Candidate passes check but crashes on run; rollback must NEVER resurrect revoked ra-u-step6.
	crashingClean := `{"__crash_on_run__": true, "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}`
	resp, app2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           crashingClean,
		"generation":            "gen-20270101030102-22222222",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-step6"},
		"verify_timeout_sec":    2,
	})
	if resp.StatusCode != http.StatusInternalServerError || app2["ok"] != false {
		t.Fatalf("expected 500 apply failure on crashing candidate, got (%d): %v", resp.StatusCode, app2)
	}
	diskBytes, err := os.ReadFile(srv.cfg.ConfigPath)
	if err != nil {
		t.Fatalf("read disk config: %v", err)
	}
	if bytes.Contains(diskBytes, []byte("ra-u-step6")) || bytes.Contains(diskBytes, []byte("ra-main")) {
		t.Fatalf("auto-rollback resurrected revoked user ra-u-step6!")
	}

	// Also verify restartGeneration latches revocationStopped (and does not spin-loop) if
	// enforceRevocationGuardOnPath fails with ErrRevocationsCorrupted on crash recovery.
	_ = os.Remove(srv.cfg.RevocationsPath())
	raCfg2 := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.30",
				"listen_port": 24443,
				"users": [{"name": "ra-u-step6b", "password": "SYNTH_STEP6B_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)
	resp, app3 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           raCfg2,
		"generation":            "gen-20270101030103-33333333",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
	})
	if resp.StatusCode != http.StatusOK || app3["ok"] != true {
		t.Fatalf("apply v3 failed (%d): %v", resp.StatusCode, app3)
	}

	// Corrupt both .ra_revocations.json and on-disk config.json, then kill child ->
	// restartGeneration must hit ErrRevocationsCorrupted, latch revocationStopped=true, and stop retrying.
	writeTestFile(t, srv.cfg.RevocationsPath(), "{corrupt-revocations", 0o600)
	writeTestFile(t, srv.cfg.ConfigPath, "{corrupt-config-json", 0o600)
	sup.mu.Lock()
	proc := sup.cmd.Process
	sup.mu.Unlock()
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	waitUntil(t, func() bool {
		sup.mu.Lock()
		defer sup.mu.Unlock()
		return sup.revocationStopped && !sup.running && sup.restartTimer == nil
	})
	sup.mu.Lock()
	restartsAtLatch := sup.restarts
	sup.mu.Unlock()
	time.Sleep(850 * time.Millisecond)
	sup.mu.Lock()
	restartsLater := sup.restarts
	runningLater := sup.running
	sup.mu.Unlock()
	if runningLater || restartsLater != restartsAtLatch {
		t.Fatalf("expected revocationStopped to stop restart loop (running=%v restarts=%d->%d)", runningLater, restartsAtLatch, restartsLater)
	}
}

func TestRepairIncompleteInstallIntentStrictFailClosed(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "intent-fail-closed.example.test"

	certSourceDir := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSourceDir, "ext"), 0o700); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSourceDir
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0

	cert1 := ca.issueLeaf(t, 9201, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	cert2 := ca.issueLeaf(t, 9202, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(cert2.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(cert2.keyPEM), 0o600)

	// 1. Perform a legitimate managed apply so active/{chain,key}.pem, current.json, watch_config.json, config.json are populated.
	resp, st1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(cert1.chainPEM),
		"key_pem":           string(cert1.keyPEM),
		"source_generation": "acme-prod-20270101040101-11111111",
	})
	if resp.StatusCode != http.StatusOK || st1["ok"] != true {
		t.Fatalf("stage cert1 failed: %v", st1)
	}
	gen1 := st1["candidate_generation"].(string)

	activeChainPath := sup.cfg.TLSActiveChainPath()
	activeKeyPath := sup.cfg.TLSActiveKeyPath()
	watchPath := sup.cfg.TLSWatchConfigPath()
	curPtrPath := sup.cfg.TLSCurrentPointerPath()
	intentPath := sup.certManager.activeInstallIntentPath()
	backupPath := sup.certManager.prevConfigBackupPath()

	managedCfg := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.40",
				"listen_port": 24542,
				"users": [{"name": "ra-u-intent1", "password": "SYNTH_INTENT_PASS_1"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, activeChainPath, activeKeyPath)

	resp, app1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           managedCfg,
		"generation":            "gen-20270101040101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        gen1,
			"source_generation": "acme-prod-20270101040101-11111111",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusOK || app1["ok"] != true {
		t.Fatalf("apply cert1 failed: %v", app1)
	}

	// Capture pristine active files + sentinel .prev_config.backup.json bytes.
	origChain, err := os.ReadFile(activeChainPath)
	if err != nil {
		t.Fatal(err)
	}
	origKey, err := os.ReadFile(activeKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	origWatch, err := os.ReadFile(watchPath)
	if err != nil {
		t.Fatal(err)
	}
	origCurPtr, err := os.ReadFile(curPtrPath)
	if err != nil {
		t.Fatal(err)
	}
	origCfg, err := os.ReadFile(srv.cfg.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	origBackup := []byte(`{"sentinel":"prev-config-backup-must-stay-untouched"}`)
	writeTestFile(t, backupPath, string(origBackup), 0o600)

	cases := []struct {
		name           string
		intentPayload  string
		removeCurrent  bool
		corruptCurrent bool
	}{
		{
			name:          "truncated json with current.json present",
			intentPayload: `{"schema_version": 1, "operation":`,
		},
		{
			name:          "truncated json without current.json (must NOT delete active certs)",
			intentPayload: `{"schema_version": 1, "operation":`,
			removeCurrent: true,
		},
		{
			name:          "empty intent file without current.json",
			intentPayload: "",
			removeCurrent: true,
		},
		{
			name:          "trailing garbage after valid json",
			intentPayload: `{"schema_version":1,"operation":"apply","new_cert_gen":"cert-20270101040202-22222222"} trailing`,
			removeCurrent: true,
		},
		{
			name:          "unknown field rejected",
			intentPayload: `{"schema_version":1,"operation":"apply","new_cert_gen":"cert-20270101040202-22222222","unexpected_key":true}`,
			removeCurrent: true,
		},
		{
			name:          "schema_version zero rejected",
			intentPayload: `{"schema_version":0,"operation":"apply","new_cert_gen":"cert-20270101040202-22222222"}`,
			removeCurrent: true,
		},
		{
			name:          "schema_version 2 rejected",
			intentPayload: `{"schema_version":2,"operation":"apply","new_cert_gen":"cert-20270101040202-22222222"}`,
			removeCurrent: true,
		},
		{
			name:          "empty operation rejected",
			intentPayload: `{"schema_version":1,"operation":"","new_cert_gen":"cert-20270101040202-22222222"}`,
			removeCurrent: true,
		},
		{
			name:          "unknown operation rejected",
			intentPayload: `{"schema_version":1,"operation":"delete","new_cert_gen":"cert-20270101040202-22222222"}`,
			removeCurrent: true,
		},
		{
			name:          "missing new_cert_gen rejected",
			intentPayload: `{"schema_version":1,"operation":"apply","new_cert_gen":""}`,
			removeCurrent: true,
		},
		{
			name:          "path traversal new_cert_gen rejected",
			intentPayload: `{"schema_version":1,"operation":"apply","new_cert_gen":"../escape"}`,
			removeCurrent: true,
		},
		{
			name:          "invalid prev_cert_gen rejected",
			intentPayload: `{"schema_version":1,"operation":"refresh","new_cert_gen":"cert-20270101040202-22222222","prev_cert_gen":"../bad"}`,
			removeCurrent: true,
		},
		{
			name:          "untrusted prev_config_backup_path rejected",
			intentPayload: fmt.Sprintf(`{"schema_version":1,"operation":"apply","new_cert_gen":"cert-20270101040202-22222222","prev_config_backup_path":%q}`, filepath.Join(dir, "outside.json")),
			removeCurrent: true,
		},
		{
			name:          "invalid new_watch_cfg rejected",
			intentPayload: `{"schema_version":1,"operation":"apply","new_cert_gen":"cert-20270101040202-22222222","new_watch_cfg":{"schema_version":1,"mode":"external","fqdn":""}}`,
			removeCurrent: true,
		},
		{
			name:           "valid intent with corrupt current.json on disk fails closed",
			intentPayload:  `{"schema_version":1,"operation":"refresh","new_cert_gen":"cert-20270101040202-22222222"}`,
			corruptCurrent: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Restore pristine current.json state for each subtest.
			if tc.removeCurrent {
				_ = os.Remove(curPtrPath)
			} else if tc.corruptCurrent {
				writeTestFile(t, curPtrPath, "{corrupt-current-json", 0o600)
			} else {
				writeTestFile(t, curPtrPath, string(origCurPtr), 0o600)
			}

			// Reset error markers before running ReloadPersistedState so we verify it explicitly sets RA_CERT_INTENT_PENDING.
			sup.certManager.SetLastError("")
			sup.mu.Lock()
			sup.raErrorCode = ""
			sup.mu.Unlock()

			writeTestFile(t, intentPath, tc.intentPayload, 0o600)
			writeTestFile(t, backupPath, string(origBackup), 0o600)

			err := sup.certManager.ReloadPersistedState()
			if err == nil || !errors.Is(err, ErrCertInstallIntentInvalid) {
				t.Fatalf("expected ErrCertInstallIntentInvalid from ReloadPersistedState, got: %v", err)
			}

			// Verify ALL files remain completely untouched on disk.
			gotIntent, err := os.ReadFile(intentPath)
			if err != nil || string(gotIntent) != tc.intentPayload {
				t.Fatalf(".install_intent.json was modified or deleted: err=%v got=%q", err, string(gotIntent))
			}
			gotBackup, err := os.ReadFile(backupPath)
			if err != nil || !bytes.Equal(gotBackup, origBackup) {
				t.Fatalf(".prev_config.backup.json was modified or deleted: err=%v", err)
			}
			gotChain, err := os.ReadFile(activeChainPath)
			if err != nil || !bytes.Equal(gotChain, origChain) {
				t.Fatalf("active/chain.pem was modified or deleted: err=%v", err)
			}
			gotKey, err := os.ReadFile(activeKeyPath)
			if err != nil || !bytes.Equal(gotKey, origKey) {
				t.Fatalf("active/key.pem was modified or deleted: err=%v", err)
			}
			gotWatch, err := os.ReadFile(watchPath)
			if err != nil || !bytes.Equal(gotWatch, origWatch) {
				t.Fatalf("watch_config.json was modified or deleted: err=%v", err)
			}
			gotCfg, err := os.ReadFile(srv.cfg.ConfigPath)
			if err != nil || !bytes.Equal(gotCfg, origCfg) {
				t.Fatalf("config.json was modified or deleted: err=%v", err)
			}

			// Status MUST report ready=false + RA_CERT_INTENT_PENDING.
			_, st := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
			if st["ready"] != false || st["error_code"] != "RA_CERT_INTENT_PENDING" {
				t.Fatalf("expected ready=false and RA_CERT_INTENT_PENDING, got: %v", st)
			}

			// All cert mutation endpoints MUST keep blocking with 409 RA_CERT_INTENT_PENDING.
			resp, instRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
				"fqdn":              fqdn,
				"chain_pem":         string(cert2.chainPEM),
				"key_pem":           string(cert2.keyPEM),
				"source_generation": "acme-prod-20270101040909-99999999",
			})
			if resp.StatusCode != http.StatusConflict || instRes["error_code"] != "RA_CERT_INTENT_PENDING" {
				t.Fatalf("expected 409 RA_CERT_INTENT_PENDING on install-managed, got (%d): %v", resp.StatusCode, instRes)
			}
			// Simulate external watch mode to verify /v1/remote-access/cert-refresh also blocks with 409 RA_CERT_INTENT_PENDING.
			sup.certManager.mu.Lock()
			savedWatch := sup.certManager.watchCfg
			sup.certManager.watchCfg = &CertWatchConfig{
				SchemaVersion:        1,
				Mode:                 "external",
				FQDN:                 fqdn,
				ExternalChainRelpath: "ext/chain.pem",
				ExternalKeyRelpath:   "ext/key.pem",
			}
			sup.certManager.mu.Unlock()
			resp, refRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/cert-refresh", token, nil)
			sup.certManager.mu.Lock()
			sup.certManager.watchCfg = savedWatch
			sup.certManager.mu.Unlock()
			if resp.StatusCode != http.StatusConflict || refRes["error_code"] != "RA_CERT_INTENT_PENDING" {
				t.Fatalf("expected 409 RA_CERT_INTENT_PENDING on cert-refresh, got (%d): %v", resp.StatusCode, refRes)
			}
		})
	}

	// 2. Verify Supervisor.Initialize() stays fail-closed (keeps gateway & status API alive while reporting RA_CERT_INTENT_PENDING
	//    and preserving corrupt .install_intent.json + active certs).
	writeTestFile(t, curPtrPath, string(origCurPtr), 0o600)
	writeTestFile(t, intentPath, `{"schema_version":1,"operation":"bad_op","new_cert_gen":"cert-20270101040202-22222222"}`, 0o600)
	sup2 := NewSupervisor(sup.cfg, NewLogBuffer(200), nil)
	t.Cleanup(func() { sup2.Shutdown(context.Background()) })
	if err := sup2.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize() should keep status API reachable on corrupt intent, got error: %v", err)
	}
	if !fileExists(intentPath) || !fileExists(activeChainPath) || !fileExists(activeKeyPath) {
		t.Fatal("Initialize() deleted corrupt .install_intent.json or active cert files!")
	}
	snap2 := sup2.RemoteAccessStatusSnapshot()
	if snap2.Ready || snap2.ErrorCode != "RA_CERT_INTENT_PENDING" {
		t.Fatalf("expected Initialize() status ready=false and RA_CERT_INTENT_PENDING, got: %+v", snap2)
	}
}
