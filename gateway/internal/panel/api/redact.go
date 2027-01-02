package api

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"policygate/gateway/internal/panel/config"
)

var sessionCookie = regexp.MustCompile(`(?i)(\bpg_session\s*=\s*"?)[^\s";,]+`)
var pemBlock = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)

type redactorCtxKey struct{}

// WithRedactor attaches a lazy secret-redactor factory to the request context
// so error responses emitted by Bind are always redacted without doing secret
// collection on successful 200 responses.
func WithRedactor(factory func() func(string) string, next http.Handler) http.Handler {
	if factory == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), redactorCtxKey{}, factory)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func redactorFromContext(ctx context.Context) func(string) string {
	if ctx != nil {
		if factory, ok := ctx.Value(redactorCtxKey{}).(func() func(string) string); ok && factory != nil {
			if fn := factory(); fn != nil {
				return fn
			}
		}
	}
	return nil
}

func isSensitiveKey(key string) bool {
	switch strings.ToLower(key) {
	case "pg_session", "auth_key", "secret", "token", "password", "api_key", "api_hash", "private_key", "key_pem", "authorization", "gateway_ctl_token", "gateway_api_secret":
		return true
	}
	return false
}

func redactErrorString(s string, fn func(string) string) string {
	if strings.Contains(s, "PRIVATE KEY-----") {
		s = pemBlock.ReplaceAllString(s, "[redacted]")
		if strings.Contains(s, "PRIVATE KEY-----") {
			return "[redacted]"
		}
	}
	if strings.Contains(s, "pg_session") {
		s = sessionCookie.ReplaceAllString(s, "${1}[redacted]")
	}
	if fn != nil {
		s = fn(s)
	}
	return config.RedactText(s)
}

// RedactErrorDetail returns a redacted deep copy of a Failure.Detail payload so
// error responses never disclose tokens, passwords, session cookies, or keys.
func RedactErrorDetail(v any, fn func(string) string) any {
	switch x := v.(type) {
	case string:
		return redactErrorString(x, fn)
	case M:
		out := make(M, len(x))
		for k, val := range x {
			if isSensitiveKey(k) {
				continue
			}
			out[k] = RedactErrorDetail(val, fn)
		}
		return out
	case Validation:
		out := make(Validation, len(x))
		for i, item := range x {
			if m, ok := RedactErrorDetail(item, fn).(M); ok {
				out[i] = m
			}
		}
		return out
	case []M:
		out := make([]M, len(x))
		for i, item := range x {
			if m, ok := RedactErrorDetail(item, fn).(M); ok {
				out[i] = m
			}
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, item := range x {
			out[i] = redactErrorString(item, fn)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = RedactErrorDetail(item, fn)
		}
		return out
	default:
		return v
	}
}

// Redact walks decoded upstream JSON, including strings containing JSON escapes.
func Redact(v any, secrets ...string) any {
	cleaned, _ := RedactChanged(v, secrets...)
	return cleaned
}

// RedactChanged lets a proxy forward the original frame when nothing was masked.
func RedactChanged(v any, secrets ...string) (any, bool) {
	return RedactChangedWith(v, nil, secrets...)
}

// RedactChangedWith applies both explicit secret literals and an optional
// broader redactor callback to every string leaf, preserving byte-identity
// when nothing matched.
func RedactChangedWith(v any, redact func(string) string, secrets ...string) (any, bool) {
	changed := false
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "PRIVATE KEY-----") {
			return "[redacted]", true
		}
		if strings.Contains(x, "pg_session") {
			cleaned := sessionCookie.ReplaceAllString(x, "${1}[redacted]")
			if cleaned != x {
				changed = true
				x = cleaned
			}
		}
		for _, sec := range secrets {
			if sec != "" && strings.Contains(x, sec) {
				x = strings.ReplaceAll(x, sec, "[redacted]")
				changed = true
			}
		}
		if redact != nil {
			if cleaned := redact(x); cleaned != x {
				x = cleaned
				changed = true
			}
		}
		return x, changed
	case M:
		for key, value := range x {
			sensitive := isSensitiveKey(key)
			for _, sec := range secrets {
				if sec != "" && (key == sec || len(sec) >= 4 && strings.Contains(key, sec)) {
					sensitive = true
				}
			}
			if sensitive {
				delete(x, key)
				changed = true
				continue
			}
			cleaned, masked := RedactChangedWith(value, redact, secrets...)
			if masked {
				x[key] = cleaned
				changed = true
			}
		}
	case []any:
		for i, value := range x {
			cleaned, masked := RedactChangedWith(value, redact, secrets...)
			if masked {
				x[i] = cleaned
				changed = true
			}
		}
	}
	return v, changed
}
