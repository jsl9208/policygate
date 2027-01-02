package nodeparser

import (
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestBuildIgnoresRealityEnabledForNonVlessProtocols(t *testing.T) {
	old := Parse("vless://fixture-uuid@a.example:443?security=reality&pbk=fixture-pbk&sid=a1b2#vless-node")
	for _, proto := range []string{"socks", "http"} {
		built := Build(api.M{
			"type":               proto,
			"tag":                "switched-" + proto,
			"server":             "proxy.example.test",
			"server_port":        1080,
			"tls_enabled":        false,
			"reality_enabled":    true,
			"reality_public_key": "fixture-pbk",
			"reality_short_id":   "a1b2",
		}, old)
		if built == nil {
			t.Fatalf("Build(%s) returned nil", proto)
		}
		if _, hasTLS := built["tls"]; hasTLS {
			t.Fatalf("protocol %s must not inherit tls from stale reality_enabled=true, got %+v", proto, built["tls"])
		}
	}
}

func TestMaskExposesRealityShortIDAndBuildSupportsExplicitClear(t *testing.T) {
	old := Parse("vless://fixture-uuid@a.example:443?security=reality&pbk=fixture-pbk&sid=deadbeef#vless-node")
	masked := Mask(old, nil)
	if masked["reality_short_id"] != "deadbeef" {
		t.Fatalf("Mask() missing reality_short_id: got %v", masked["reality_short_id"])
	}

	// Updating with a new short_id replaces it.
	updated := Build(api.M{
		"type":             "vless",
		"tag":              "vless-node",
		"server":           "a.example",
		"server_port":      443,
		"reality_enabled":  true,
		"reality_short_id": "1234abcd",
	}, old)
	realUpdated := api.Obj(api.Obj(updated["tls"])["reality"])
	if realUpdated["short_id"] != "1234abcd" || realUpdated["public_key"] != "fixture-pbk" {
		t.Fatalf("unexpected reality after short_id update: %+v", realUpdated)
	}

	// Explicitly clearing with empty string removes short_id while preserving public_key.
	cleared := Build(api.M{
		"type":             "vless",
		"tag":              "vless-node",
		"server":           "a.example",
		"server_port":      443,
		"reality_enabled":  true,
		"reality_short_id": "",
	}, updated)
	realCleared := api.Obj(api.Obj(cleared["tls"])["reality"])
	if _, exists := realCleared["short_id"]; exists {
		t.Fatalf("short_id should be removed when explicitly empty, got %+v", realCleared)
	}
	if realCleared["public_key"] != "fixture-pbk" {
		t.Fatalf("public_key should be preserved when omitted, got %+v", realCleared)
	}
}
