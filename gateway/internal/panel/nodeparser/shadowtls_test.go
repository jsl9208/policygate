package nodeparser

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestShadowTLSParseClashAndCompat(t *testing.T) {
	clashNode := Clash(api.M{
		"type":               "ss",
		"name":               "HK-STLS",
		"server":             "198.51.100.10",
		"port":               443,
		"cipher":             "2022-blake3-aes-128-gcm",
		"password":           "AAAAAAAAAAAAAAAAAAAAAA==",
		"client-fingerprint": "chrome",
		"plugin":             "shadowtls",
		"plugin-opts": api.M{
			"host":             "www.example.com",
			"password":         12345678,
			"version":          3,
			"alpn":             []any{"h2", "http/1.1"},
			"skip-cert-verify": true,
		},
	})
	if clashNode == nil {
		t.Fatal("expected valid Clash shadow-tls node")
	}
	if clashNode["plugin"] != "shadow-tls" {
		t.Fatalf("plugin = %v, want shadow-tls", clashNode["plugin"])
	}
	opts := api.S(clashNode, "plugin_opts")
	for _, want := range []string{"host=www.example.com", "password=12345678", "version=3", "client-fingerprint=chrome", "alpn=h2,http/1.1", "skip-cert-verify=true"} {
		if !strings.Contains(opts, want) {
			t.Fatalf("plugin_opts %q missing %q", opts, want)
		}
	}
	compat := Compat(clashNode)
	if compat["singbox"] != true || compat["clash"] != true || compat["surge"] != true {
		t.Fatalf("expected all 3 clients compatible, got %+v", compat)
	}
	masked, _ := json.Marshal(Mask(clashNode, []string{"香港"}))
	if strings.Contains(string(masked), "12345678") || strings.Contains(string(masked), "AAAAAAAA") {
		t.Fatalf("Mask leaked secrets: %s", string(masked))
	}

	// SIP002 ss:// URI with semicolon plugin options.
	uri := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:ss-pass")) +
		"@198.51.100.11:443/?plugin=" + url.QueryEscape("shadow-tls;host=cdn.example.com;password=stls-uri-pass;version=3") + "#HK-URI"
	uriNode := Parse(uri)
	if uriNode == nil || uriNode["plugin"] != "shadow-tls" || !strings.Contains(api.S(uriNode, "plugin_opts"), "password=stls-uri-pass") {
		t.Fatalf("unexpected SIP002 shadow-tls node: %+v", uriNode)
	}
	if c := Compat(uriNode); c["singbox"] != true || c["clash"] != true || c["surge"] != true {
		t.Fatalf("unexpected SIP002 shadow-tls compat: %+v", c)
	}

	// Shadowrocket-style ?shadow-tls=<base64-json> URI.
	rawJSON := base64.RawURLEncoding.EncodeToString([]byte(`{"host":"cdn.example.test","password":"b64-password","version":3}`))
	srURI := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:ss-pass")) +
		"@198.51.100.12:443/?shadow-tls=" + rawJSON + "#HK-SR"
	srNode := Parse(srURI)
	if srNode == nil || srNode["plugin"] != "shadow-tls" || api.S(srNode, "plugin_opts") != "host=cdn.example.test;password=b64-password;version=3" {
		t.Fatalf("unexpected base64-json shadow-tls node: %+v", srNode)
	}

	// Invalid shadow-tls (v3 missing password) must report incompatible across all targets.
	invalidNode := Clash(api.M{
		"type":     "ss",
		"name":     "HK-STLS-Invalid",
		"server":   "198.51.100.13",
		"port":     443,
		"cipher":   "aes-256-gcm",
		"password": "ss-pass",
		"plugin":   "shadow-tls",
		"plugin-opts": api.M{
			"host":    "www.example.com",
			"version": 3,
		},
	})
	if c := Compat(invalidNode); c["singbox"] != false || c["clash"] != false || c["surge"] != false {
		t.Fatalf("expected invalid shadow-tls node incompatible on all clients, got %+v", c)
	}

	// Editing an existing shadowsocks + shadow-tls node without supplying plugin_opts preserves stored plugin_opts.
	edited := Build(api.M{"type": "shadowsocks", "tag": "HK-STLS-Renamed", "server": "198.51.100.14", "server_port": 8443}, clashNode)
	if edited == nil || edited["plugin"] != "shadow-tls" || edited["plugin_opts"] != clashNode["plugin_opts"] {
		t.Fatalf("editing shadowsocks lost plugin/plugin_opts: %+v", edited)
	}
}
