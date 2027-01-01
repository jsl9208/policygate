package config

import (
	"strings"
	"testing"
)

func TestCollectSecretsRedactsPluginOptsPassword(t *testing.T) {
	s := Settings{SecretsDir: t.TempDir()}
	redact := s.CollectSecrets(map[string]any{
		"type":        "shadowsocks",
		"tag":         "HK-STLS",
		"server":      "198.51.100.10",
		"server_port": 443,
		"password":    "ss-top-secret-value",
		"plugin":      "shadow-tls",
		"plugin_opts": "host=www.example.com;password=stls-hidden-secret;version=3",
	})

	out := redact("handshake error with stls-hidden-secret on www.example.com using ss-top-secret-value")
	if strings.Contains(out, "stls-hidden-secret") || strings.Contains(out, "ss-top-secret-value") {
		t.Fatalf("secret leaked after redaction: %s", out)
	}
	if !strings.Contains(out, "www.example.com") {
		t.Fatalf("non-secret host unexpectedly redacted: %s", out)
	}
}
