package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBindRedactsErrorResponsesWithContextRedactor(t *testing.T) {
	const secretVal = "super-secret-ctl-token-9988"
	const sessVal = "session-cookie-secret-7766"

	mux := http.NewServeMux()
	Bind(mux, "GET /api/test/err", func(r *http.Request, b M) (M, *Failure) {
		return Fail(500, M{
			"message": "failed with " + secretVal + " and Cookie: pg_session=" + sessVal,
			"token":   "should-be-stripped",
			"nested":  []string{"bearer " + secretVal, "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"},
		})
	})
	Bind(mux, "GET /api/test/ok", func(r *http.Request, b M) (M, *Failure) {
		return M{"status": "clean"}, nil
	})

	called := 0
	handler := WithRedactor(func() func(string) string {
		called++
		return func(s string) string {
			return strings.ReplaceAll(s, secretVal, "***")
		}
	}, mux)

	// 1. Successful 200 response must not invoke lazy secret collection.
	wOK := httptest.NewRecorder()
	handler.ServeHTTP(wOK, httptest.NewRequest(http.MethodGet, "/api/test/ok", nil))
	if wOK.Code != http.StatusOK || called != 0 {
		t.Fatalf("expected 200 without invoking redactor factory, code=%d called=%d", wOK.Code, called)
	}

	// 2. Error response must redact collected secrets, session cookie, PEM keys, and sensitive map keys.
	wErr := httptest.NewRecorder()
	handler.ServeHTTP(wErr, httptest.NewRequest(http.MethodGet, "/api/test/err", nil))
	if wErr.Code != http.StatusInternalServerError || called != 1 {
		t.Fatalf("expected 500 with redactor invoked once, code=%d called=%d", wErr.Code, called)
	}
	body := wErr.Body.String()
	for _, leak := range []string{secretVal, sessVal, "should-be-stripped", "BEGIN OPENSSH PRIVATE KEY"} {
		if strings.Contains(body, leak) {
			t.Fatalf("error response leaked %q: %s", leak, body)
		}
	}
}
