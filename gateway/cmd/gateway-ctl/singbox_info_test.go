package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseSingBoxVersionOutput(t *testing.T) {
	raw := `sing-box version 1.12.25

Environment: go1.23.6 linux/amd64
Tags: with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api
Revision: abcdef123456
CGO: disabled`

	info := ParseSingBoxVersionOutput(raw)
	if info.Version != "1.12.25" {
		t.Fatalf("expected version 1.12.25, got %q", info.Version)
	}
	if len(info.Tags) != 7 {
		t.Fatalf("expected 7 build tags, got %d (%v)", len(info.Tags), info.Tags)
	}
	if info.Capabilities.Profile != "v1.12" {
		t.Fatalf("expected profile v1.12, got %q", info.Capabilities.Profile)
	}
	if !info.Capabilities.RuleActions || !info.Capabilities.TypedDNS || !info.Capabilities.DefaultDomainResolver {
		t.Fatalf("expected 1.12 capabilities to be true: %+v", info.Capabilities)
	}
	if info.Capabilities.LegacyOutboundFieldsRemoved {
		t.Fatalf("expected legacy_outbound_fields_removed=false for 1.12")
	}

	// Verify 1.13+ capability detection
	info13 := ParseSingBoxVersionOutput("sing-box version 1.13.1\nTags: with_clash_api")
	if info13.Capabilities.Profile != "v1.13+" || !info13.Capabilities.LegacyOutboundFieldsRemoved {
		t.Fatalf("unexpected 1.13 capabilities: %+v", info13.Capabilities)
	}
}

func TestParseConfigOverlayRedactsSecret(t *testing.T) {
	rawConfig := `{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{"type": "direct", "tag": "dns-in", "listen": "::", "listen_port": 1053},
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}
		],
		"experimental": {
			"cache_file": {"enabled": true, "path": "/var/lib/policygate-gateway/cache.db"},
			"clash_api": {
				"external_controller": "0.0.0.0:9095",
				"secret": "super-top-secret-clash-key"
			}
		}
	}`

	summary, clash := ParseConfigOverlay([]byte(rawConfig))
	if summary.TProxyPort == nil || *summary.TProxyPort != 7895 {
		t.Fatalf("expected tproxy_port 7895, got %v", summary.TProxyPort)
	}
	if summary.DNSPort == nil || *summary.DNSPort != 1053 {
		t.Fatalf("expected dns_port 1053, got %v", summary.DNSPort)
	}
	if summary.MixedPort == nil || *summary.MixedPort != 7890 {
		t.Fatalf("expected mixed_port 7890, got %v", summary.MixedPort)
	}
	if summary.ClashAPIListen == nil || *summary.ClashAPIListen != "0.0.0.0:9095" {
		t.Fatalf("expected clash_api_listen 0.0.0.0:9095, got %v", summary.ClashAPIListen)
	}
	if !summary.ClashAPISecretSet {
		t.Fatalf("expected clash_api_secret_set=true")
	}
	if summary.CacheFilePath == nil || *summary.CacheFilePath != "/var/lib/policygate-gateway/cache.db" {
		t.Fatalf("expected cache_file_path, got %v", summary.CacheFilePath)
	}
	if clash.Secret != "super-top-secret-clash-key" {
		t.Fatalf("internal clash secret should be parsed for probing")
	}

	serialized, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	if strings.Contains(string(serialized), "super-top-secret-clash-key") {
		t.Fatalf("serialized overlay summary leaked clash secret: %s", string(serialized))
	}
}
