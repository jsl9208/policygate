package gwdriver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/config"
)

func TestApplyPropagatesStructuredErrorCodeAndRolledBack(t *testing.T) {
	t.Run("http_500_with_error_code_and_rolled_back", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"ok":false,"applied":false,"error_code":"APPLY_HEALTH_CHECK_FAILED","rolled_back":true,"error":"raw secret unit-ctl-token"}`)
		}))
		defer srv.Close()
		d := NativeAgentDriver{config.Runtime{GatewayCtlURL: srv.URL, GatewayCtlToken: "unit-ctl-token"}}
		err := d.Apply(context.Background(), "abc1234", []byte("{}"))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected errors.Is(err, ErrUnavailable), got %v", err)
		}
		var ae *ApplyError
		if !errors.As(err, &ae) {
			t.Fatalf("expected *ApplyError, got %T (%v)", err, err)
		}
		if ae.ErrorCode != "APPLY_HEALTH_CHECK_FAILED" || !ae.RolledBack {
			t.Fatalf("unexpected ApplyError fields: %+v", ae)
		}
		if strings.Contains(err.Error(), "unit-ctl-token") {
			t.Fatalf("raw secret leaked in ApplyError: %v", err)
		}
	})

	t.Run("http_422_unwraps_to_ErrInvalid", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprint(w, `{"ok":false,"applied":false,"error_code":"CONFIG_CHECK_FAILED","rolled_back":false}`)
		}))
		defer srv.Close()
		d := NativeAgentDriver{config.Runtime{GatewayCtlURL: srv.URL, GatewayCtlToken: "unit-ctl-token"}}
		err := d.Apply(context.Background(), "abc1234", []byte("{}"))
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("expected errors.Is(err, ErrInvalid), got %v", err)
		}
		var ae *ApplyError
		if !errors.As(err, &ae) || ae.ErrorCode != "CONFIG_CHECK_FAILED" || ae.RolledBack {
			t.Fatalf("unexpected ApplyError: %+v", ae)
		}
	})

	t.Run("http_200_applied_false_extracts_outcome", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"ok":true,"applied":false,"error_code":"ROLLBACK_SUCCEEDED","rolled_back":true}`)
		}))
		defer srv.Close()
		d := NativeAgentDriver{config.Runtime{GatewayCtlURL: srv.URL, GatewayCtlToken: "unit-ctl-token"}}
		err := d.Apply(context.Background(), "abc1234", []byte("{}"))
		var ae *ApplyError
		if !errors.As(err, &ae) || ae.ErrorCode != "ROLLBACK_SUCCEEDED" || !ae.RolledBack {
			t.Fatalf("expected ApplyError on applied=false, got %v", err)
		}
	})
}

func TestLegacySSHBuildApplyCommandCompatibility(t *testing.T) {
	const reload = "/etc/init.d/sing-box reload"

	// 1. Authenticated local API health check supports localhost / [::1] / 127.0.0.1
	//    and avoids curl -H @- while keeping secrets out of argv.
	for _, health := range []string{
		"http://127.0.0.1:9090/version",
		"http://localhost:9090/version",
		"http://[::1]:9090/version",
	} {
		cmd, input, err := buildApplyCommand(reload, health, "http://192.0.2.1:9090", `sec"ret\val`)
		if err != nil {
			t.Fatalf("buildApplyCommand(%s) failed: %v", health, err)
		}
		if strings.Contains(cmd, "-H @-") {
			t.Fatalf("command must not rely on curl -H @-: %s", cmd)
		}
		if !strings.Contains(cmd, `curl -K "$hdr"`) || !strings.Contains(cmd, "NO_PROXY='*'") {
			t.Fatalf("expected curl -K and NO_PROXY='*' in command: %s", cmd)
		}
		if strings.Contains(cmd, `sec"ret\val`) {
			t.Fatalf("secret must never appear in remote shell command argv: %s", cmd)
		}
		if !strings.Contains(string(input), `header = "Authorization: Bearer sec\"ret\\val"`) {
			t.Fatalf("expected escaped curl config header in stdin, got %q", string(input))
		}
		if shPath, lookErr := exec.LookPath("sh"); lookErr == nil {
			if out, synErr := exec.Command(shPath, "-n", "-c", cmd).CombinedOutput(); synErr != nil {
				t.Fatalf("generated shell script failed sh -n: %v (%s)", synErr, string(out))
			}
		}
	}

	// 2. Unauthenticated health check includes uclient-fetch and wget fallback for OpenWrt/BusyBox.
	cmd, input, err := buildApplyCommand(reload, "http://127.0.0.1:9090/version", "http://192.0.2.1:9090", "")
	if err != nil {
		t.Fatalf("buildApplyCommand no-auth failed: %v", err)
	}
	for _, want := range []string{"NO_PROXY='*'", "uclient-fetch", "wget"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("expected %q in unauthenticated health command: %s", want, cmd)
		}
	}
	if string(input) != "http://127.0.0.1:9090/version\n" {
		t.Fatalf("unexpected stdin for no-auth health check: %q", string(input))
	}
	if shPath, lookErr := exec.LookPath("sh"); lookErr == nil {
		if out, synErr := exec.Command(shPath, "-n", "-c", cmd).CombinedOutput(); synErr != nil {
			t.Fatalf("generated no-auth shell script failed sh -n: %v (%s)", synErr, string(out))
		}
	}
}
