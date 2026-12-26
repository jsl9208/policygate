package publish

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

type recordingFallbackController struct {
	applyCalls         int
	applyFallbackCalls int
	lastSHA            string
	lastConfig         []byte
	lastSpec           *fallbackspec.Spec
}

func (r *recordingFallbackController) Apply(_ context.Context, sha string, data []byte) error {
	r.applyCalls++
	r.lastSHA = sha
	r.lastConfig = append([]byte(nil), data...)
	r.lastSpec = nil
	return nil
}

func (r *recordingFallbackController) ApplyWithFallback(_ context.Context, sha string, data []byte, spec *fallbackspec.Spec) error {
	r.applyFallbackCalls++
	r.lastSHA = sha
	r.lastConfig = append([]byte(nil), data...)
	r.lastSpec = spec.Clone()
	return nil
}

func TestLiveFallbackSpecRebindAndApplyPropagation(t *testing.T) {
	dir := t.TempDir()
	liveDir := filepath.Join(dir, "live")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}

	origBytes := []byte(`{"outbounds":[{"type":"selector","tag":"🇺🇸 美国","outbounds":["US-1","US-2"],"default":"US-1"}]}`)
	overlaidBytes := []byte(`{"outbounds":[{"type":"selector","tag":"🇺🇸 美国","outbounds":["US-1","US-2"],"default":"US-1"}],"route":{"rules":[{"ip_cidr":["198.51.100.10/32"],"outbound":"US-1"}]}}`)

	spec := &fallbackspec.Spec{
		Version:      fallbackspec.SchemaVersion,
		ConfigSHA256: fallbackspec.ConfigDigest(origBytes),
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:         "🇺🇸 美国",
				Kind:        "region",
				Members:     []string{"US-1", "US-2"},
				IntervalSec: 30,
			},
		},
	}
	spec.Normalize()
	rawSpec := `{"version":1,"config_sha256":"` + spec.ConfigSHA256 + `","groups":[{"tag":"🇺🇸 美国","kind":"region","members":["US-1","US-2"],"url":"http://cp.cloudflare.com/generate_204","interval_sec":30,"timeout_ms":5000,"max_failed_times":3,"recover_success_times":2,"switch_cooldown_sec":30,"auto_failback":true,"manual_override_mode":"rescue"}]}`
	if err := os.WriteFile(filepath.Join(liveDir, "fallback_spec.json"), []byte(rawSpec), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := &recordingFallbackController{}
	svc := &Service{
		State:      &api.State{PolicyStore: &store.PolicyStore{DataDir: dir}},
		Controller: ctrl,
	}

	loaded := svc.loadLiveFallbackSpec(overlaidBytes)
	if loaded == nil {
		t.Fatalf("expected loadLiveFallbackSpec to return spec")
	}
	wantDigest := fallbackspec.ConfigDigest(overlaidBytes)
	if loaded.ConfigSHA256 != wantDigest {
		t.Fatalf("expected rebound ConfigSHA256=%s, got %s", wantDigest, loaded.ConfigSHA256)
	}

	if err := svc.applyToGateway(context.Background(), "abc1234", overlaidBytes, loaded); err != nil {
		t.Fatalf("applyToGateway failed: %v", err)
	}
	if ctrl.applyFallbackCalls != 1 || ctrl.applyCalls != 0 {
		t.Fatalf("expected ApplyWithFallback=1 Apply=0, got %d / %d", ctrl.applyFallbackCalls, ctrl.applyCalls)
	}
	if ctrl.lastSpec == nil || ctrl.lastSpec.ConfigSHA256 != wantDigest || len(ctrl.lastSpec.Groups) != 1 {
		t.Fatalf("unexpected propagated spec: %+v", ctrl.lastSpec)
	}
}
