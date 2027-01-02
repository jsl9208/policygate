package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

type stubController struct {
	applyErr error
	calls    int
}

func (c *stubController) Apply(_ context.Context, _ string, _ []byte) error {
	c.calls++
	return c.applyErr
}

func TestRollbackBusyLockPreventsDraftOverwrite(t *testing.T) {
	s := fixture(t)
	mux := http.NewServeMux()
	s.Register(mux)

	res := s.run(context.Background(), api.M{"message": "v1", "check_remote": false}, true, true, discard)
	if res["applied"] != true {
		t.Fatalf("initial publish failed: %+v", res)
	}
	sha1 := api.S(res, "commit_sha")

	// Modify draft to a distinct policy that must NOT be overwritten while busy.
	sentinel := "version: 1\nscenes:\n  - name: BusyGuard\n    options:\n      - DIRECT\nroutes: []\n"
	if err := s.WritePolicy([]byte(sentinel)); err != nil {
		t.Fatal(err)
	}
	before, err := s.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}

	// Hold s.busy as if another publish is in progress.
	s.busy.Store(true)
	defer s.busy.Store(false)

	req := httptest.NewRequest(http.MethodPost, "/api/history/"+sha1+"/rollback", bytes.NewBufferString(`{"auto_publish":true}`))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when publish busy, got %d body=%s", w.Code, w.Body.String())
	}
	after, err := s.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatalf("draft policy was overwritten despite busy lock: got %q want %q", string(after), string(before))
	}
}

func TestRollbackDefaultReloadCanonicalAndNoChangesHTTP200(t *testing.T) {
	s := fixture(t)
	ctrl := &stubController{}
	s.Controller = ctrl
	mux := http.NewServeMux()
	s.Register(mux)

	// Publish v1 with non-canonical YAML on disk (extra comments/whitespace)
	// so git history stores non-canonical bytes that rollback must canonicalize.
	starterRaw, err := s.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	nonCanonV1 := "# legacy non-canonical comment\n\n" + string(starterRaw) + "\n# trailing\n"
	if err := os.WriteFile(filepath.Join(s.DataDir, "policy.yaml"), []byte(nonCanonV1), 0600); err != nil {
		t.Fatal(err)
	}
	res1 := s.run(context.Background(), api.M{"message": "v1", "check_remote": false}, true, true, discard)
	if res1["applied"] != true {
		t.Fatalf("v1 publish failed: %+v", res1)
	}
	sha1 := api.S(res1, "commit_sha")
	if ctrl.calls != 1 {
		t.Fatalf("expected 1 gateway apply on v1, got %d", ctrl.calls)
	}

	// Publish v2 with an additional route so v2 genuinely differs from v1.
	p, _, err := s.Policy()
	if err != nil {
		t.Fatal(err)
	}
	routes := api.Arr(p["routes"])
	routes = append([]any{api.M{"tag": "rollback-test", "domain_suffix": []any{"rollback.example.test"}, "to": "DIRECT"}}, routes...)
	p["routes"] = routes
	if err := s.WritePolicy(mustMarshalPolicy(t, p)); err != nil {
		t.Fatal(err)
	}
	res2 := s.run(context.Background(), api.M{"message": "v2", "check_remote": false}, true, true, discard)
	if res2["applied"] != true {
		t.Fatalf("v2 publish failed: %+v", res2)
	}
	sha2 := api.S(res2, "commit_sha")
	if sha2 == sha1 {
		t.Fatal("expected distinct commit sha for v2")
	}

	// 1. Rollback to CURRENT live sha2 with auto_publish=true -> no_changes && passed -> HTTP 200 (not 422!).
	reqSame := httptest.NewRequest(http.MethodPost, "/api/history/"+sha2+"/rollback", bytes.NewBufferString(`{"auto_publish":true}`))
	wSame := httptest.NewRecorder()
	mux.ServeHTTP(wSame, reqSame)
	if wSame.Code != http.StatusOK {
		t.Fatalf("expected 200 for no-changes rollback, got %d body=%s", wSame.Code, wSame.Body.String())
	}
	var sameBody api.M
	if err := json.Unmarshal(wSame.Body.Bytes(), &sameBody); err != nil {
		t.Fatal(err)
	}
	if sameBody["ok"] != true || sameBody["no_changes"] != true || sameBody["published"] != false {
		t.Fatalf("unexpected no-changes rollback response: %+v", sameBody)
	}

	// 2. Rollback to v1 with auto_publish=true and NO reload_momo/reload_gateway field:
	//    must default to reloading gateway (ctrl.calls increments) and leave dirty=false.
	callsBefore := ctrl.calls
	reqPrev := httptest.NewRequest(http.MethodPost, "/api/history/"+sha1+"/rollback", bytes.NewBufferString(`{"auto_publish":true}`))
	wPrev := httptest.NewRecorder()
	mux.ServeHTTP(wPrev, reqPrev)
	if wPrev.Code != http.StatusOK {
		t.Fatalf("expected 200 for rollback to v1, got %d body=%s", wPrev.Code, wPrev.Body.String())
	}
	if ctrl.calls != callsBefore+1 {
		t.Fatalf("expected gateway reload to run by default during rollback, calls=%d want=%d", ctrl.calls, callsBefore+1)
	}

	// Verify draft and live/policy.yaml have identical canonical bytes (no phantom dirty: true).
	draftBytes, err := s.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	liveBytes, err := store.ReadFile(s.DataDir, "live/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(draftBytes, liveBytes) {
		t.Fatalf("draft and live/policy.yaml diverged after rollback (phantom dirty):\ndraft=%q\nlive=%q", string(draftBytes), string(liveBytes))
	}

	wStatus := httptest.NewRecorder()
	mux.ServeHTTP(wStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var statusBody api.M
	if err := json.Unmarshal(wStatus.Body.Bytes(), &statusBody); err != nil {
		t.Fatal(err)
	}
	if statusBody["dirty"] != false {
		t.Fatalf("expected dirty=false after canonical rollback, got %+v", statusBody["dirty"])
	}
}

func TestTailscaleLoadErrorFailsClosedOnReapplyAndDeviceBoost(t *testing.T) {
	s := fixture(t)
	ctrl := &stubController{}
	s.Controller = ctrl
	mux := http.NewServeMux()
	s.Register(mux)

	res := s.run(context.Background(), api.M{"message": "v1", "check_remote": false}, true, true, discard)
	if res["applied"] != true {
		t.Fatalf("publish failed: %+v", res)
	}
	sha := api.S(res, "commit_sha")

	// Corrupt secrets/remote-access/tailscale.json -> LoadTailscale must return error and fail closed.
	tsPath := filepath.Join(s.SecretsDir, "remote-access", "tailscale.json")
	if err := os.MkdirAll(filepath.Dir(tsPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tsPath, []byte("{corrupt-json"), 0600); err != nil {
		t.Fatal(err)
	}

	callsBefore := ctrl.calls
	req := httptest.NewRequest(http.MethodPost, "/api/publish/reapply?sha="+sha, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 fail-closed on corrupt tailscale.json, got %d body=%s", w.Code, w.Body.String())
	}
	if ctrl.calls != callsBefore {
		t.Fatalf("controller Apply should not have been called when tailscale.json is corrupt")
	}

	// Device boost gateway Apply must also fail closed when tailscale.json is corrupt.
	gw := s.boostGateway()
	if gw.Unsupported != "" {
		t.Fatalf("unexpected unsupported message: %s", gw.Unsupported)
	}
	if err := gw.Apply(context.Background()); err == nil {
		t.Fatal("expected boostGateway.Apply to fail closed on corrupt tailscale.json")
	}
	if ctrl.calls != callsBefore {
		t.Fatalf("controller Apply should not have been called by boostGateway on corrupt tailscale.json")
	}
}

func TestPublishGatewayApplyFailurePropagatesStructuredErrorAndRollsBackLive(t *testing.T) {
	t.Run("rolls_back_to_previous_live_generation", func(t *testing.T) {
		s := fixture(t)
		s.busy = new(atomic.Bool)
		ctrl := &stubController{}
		s.Controller = ctrl

		// Publish v1 successfully.
		res1 := s.run(context.Background(), api.M{"message": "v1", "check_remote": false}, true, true, discard)
		if res1["applied"] != true {
			t.Fatalf("v1 publish failed: %+v", res1)
		}
		sha1 := api.S(res1, "commit_sha")

		// Modify policy for v2.
		p, _, err := s.Policy()
		if err != nil {
			t.Fatal(err)
		}
		p["routes"] = append([]any{api.M{"tag": "apply-fail-test", "domain_suffix": []any{"applyfail.example.test"}, "to": "DIRECT"}}, api.Arr(p["routes"])...)
		if err := s.WritePolicy(mustMarshalPolicy(t, p)); err != nil {
			t.Fatal(err)
		}

		// Configure controller to return structured ApplyError.
		ctrl.applyErr = &gwdriver.ApplyError{
			Err:        gwdriver.ErrInvalid,
			ErrorCode:  "APPLY_HEALTH_CHECK_FAILED",
			RolledBack: true,
		}

		res2 := s.run(context.Background(), api.M{"message": "v2", "check_remote": false}, true, true, discard)
		if res2["applied"] != false || res2["passed"] != false {
			t.Fatalf("expected failed publish when gateway apply fails, got %+v", res2)
		}
		if res2["live_rolled_back"] != true {
			t.Fatalf("expected live_rolled_back=true, got %+v", res2)
		}
		if api.S(res2, "error_code") != "APPLY_HEALTH_CHECK_FAILED" || res2["rolled_back"] != true {
			t.Fatalf("expected structured error_code and rolled_back on result, got %+v", res2)
		}
		gwSync := api.Obj(res2["gateway_sync"])
		if api.S(gwSync, "error_code") != "APPLY_HEALTH_CHECK_FAILED" || gwSync["rolled_back"] != true {
			t.Fatalf("expected structured error_code and rolled_back in gateway_sync, got %+v", gwSync)
		}
		// live/ must have been restored to sha1.
		if got := api.S(s.Manifest(), "commit_sha"); got != sha1 {
			t.Fatalf("live/ manifest commit_sha = %q, want restored %q", got, sha1)
		}
	})

	t.Run("rolls_back_first_publish_to_empty_live", func(t *testing.T) {
		s := fixture(t)
		s.busy = new(atomic.Bool)
		s.Controller = &stubController{applyErr: errors.New("gateway down")}

		res := s.run(context.Background(), api.M{"message": "first", "check_remote": false}, true, true, discard)
		if res["applied"] != false || res["live_rolled_back"] != true {
			t.Fatalf("expected first publish apply failure to roll back live/, got %+v", res)
		}
		if s.Manifest() != nil {
			t.Fatalf("expected empty live/ manifest after rolling back failed first publish, got %+v", s.Manifest())
		}
	})
}

func mustMarshalPolicy(t *testing.T, p api.M) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := store.CanonicalYAML(b)
	if err != nil {
		t.Fatal(err)
	}
	return canon
}
