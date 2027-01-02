package render

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"
)

func TestSingboxRenderOutboundSanitization(t *testing.T) {
	raw, err := Render([]byte(`{
		"target": "singbox",
		"proxies": [
			{
				"type": "trojan",
				"tag": "safe-trojan",
				"server": "198.51.100.1",
				"server_port": 443,
				"password": "demo",
				"multiplex": {"enabled": true, "protocol": "h2mux", "max_connections": 4, "padding": true},
				"tcp_fast_open": true,
				"tcp_multi_path": true,
				"connect_timeout": "5s",
				"udp_fragment": true,
				"domain_resolver": {"server": "public", "strategy": "ipv4_only"},
				"default_domain_resolver": "public",
				"netns": "/var/run/netns/host",
				"bind_interface": "eth0",
				"inet4_bind_address": "192.0.2.1",
				"inet6_bind_address": "2001:db8::1",
				"bind_address_no_port": true,
				"routing_mark": 123,
				"reuse_addr": true,
				"protect_path": "/run/protect.sock",
				"override_address": "192.0.2.50",
				"override_port": 8080,
				"tls": {
					"enabled": true,
					"server_name": "edge.example.test",
					"certificate_path": "/etc/passwd",
					"key_path": "/etc/shadow",
					"certificate": "-----BEGIN CERTIFICATE-----\ninline-cert",
					"key": "-----BEGIN PRIVATE KEY-----\ninline-key",
					"ech": {
						"enabled": true,
						"config": ["-----BEGIN ECH CONFIGS-----", "AEj+demo", "-----END ECH CONFIGS-----"],
						"config_path": "/etc/hosts"
					},
					"acme": {"data_directory": "/tmp/acme"},
					"kernel_tx": true,
					"kernel_rx": true
				}
			},
			{"type": "tuic", "tag": "safe-tuic", "server": "198.51.100.5", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001", "congestion_control": "bbr", "udp_relay_mode": "native"},
			{"type": "direct", "tag": "forged-direct"},
			{"type": "block", "tag": "forged-block"},
			{"type": "dns", "tag": "forged-dns"},
			{"type": "selector", "tag": "forged-selector", "outbounds": ["safe-trojan"]},
			{"type": "urltest", "tag": "forged-urltest", "outbounds": ["safe-trojan"]},
			{"type": "shadowsocks", "tag": "evil-plugin", "server": "198.51.100.2", "server_port": 8388, "method": "aes-256-gcm", "password": "p", "plugin": "/bin/sh", "plugin_opts": "-c id"},
			{"type": "trojan", "tag": "bad-port", "server": "198.51.100.3", "server_port": 70000, "password": "p"},
			{"type": "trojan", "tag": "ctrl\nname", "server": "198.51.100.4", "server_port": 443, "password": "p"}
		],
		"config": {"groups": [], "rules": [], "final": "DIRECT"}
	}`))
	if err != nil {
		t.Fatalf("render singbox failed: %v", err)
	}
	var resp struct{ Content string }
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(resp.Content), &doc); err != nil {
		t.Fatal(err)
	}
	byTag := map[string]map[string]any{}
	for _, ob := range doc.Outbounds {
		if tag, _ := ob["tag"].(string); tag != "" {
			byTag[tag] = ob
		}
	}
	for _, dropped := range []string{"forged-direct", "forged-block", "forged-dns", "forged-selector", "forged-urltest", "evil-plugin", "bad-port", "ctrl\nname"} {
		if _, exists := byTag[dropped]; exists {
			t.Errorf("malicious/invalid outbound %q was not dropped", dropped)
		}
	}
	if byTag["safe-tuic"] == nil {
		t.Fatalf("safe-tuic missing from outbounds")
	}
	safe := byTag["safe-trojan"]
	if safe == nil {
		t.Fatalf("safe-trojan missing from outbounds")
	}
	for _, forbidden := range []string{
		"netns", "bind_interface", "inet4_bind_address", "inet6_bind_address",
		"bind_address_no_port", "routing_mark", "reuse_addr", "protect_path",
		"override_address", "override_port",
	} {
		if _, exists := safe[forbidden]; exists {
			t.Errorf("forbidden field %q leaked into sing-box outbound", forbidden)
		}
	}
	// Legitimate protocol & benign dial options must pass through intact.
	mux, _ := safe["multiplex"].(map[string]any)
	if mux == nil || mux["enabled"] != true || mux["protocol"] != "h2mux" || mux["padding"] != true {
		t.Fatalf("multiplex lost during sanitization: %+v", safe["multiplex"])
	}
	if safe["tcp_fast_open"] != true || safe["tcp_multi_path"] != true || safe["connect_timeout"] != "5s" || safe["udp_fragment"] != true {
		t.Fatalf("benign dial options lost during sanitization: %+v", safe)
	}
	if safe["default_domain_resolver"] != "public" {
		t.Fatalf("default_domain_resolver lost during sanitization: %+v", safe["default_domain_resolver"])
	}
	tls, _ := safe["tls"].(map[string]any)
	if tls == nil || tls["enabled"] != true || tls["server_name"] != "edge.example.test" {
		t.Fatalf("legitimate tls fields lost: %+v", tls)
	}
	for _, forbidden := range []string{"certificate_path", "key_path", "certificate", "key", "acme"} {
		if _, exists := tls[forbidden]; exists {
			t.Errorf("forbidden tls field %q leaked into sing-box outbound", forbidden)
		}
	}
	ech, _ := tls["ech"].(map[string]any)
	if ech == nil || ech["enabled"] != true || len(ech["config"].([]any)) != 3 {
		t.Fatalf("inline tls.ech config was unexpectedly stripped: %+v", tls["ech"])
	}
	if _, exists := ech["config_path"]; exists {
		t.Errorf("forbidden tls.ech.config_path leaked into sing-box outbound")
	}

	// sanitizeSingboxNode preserves kTLS flags, inline tls.ech, and domain_resolver,
	// while stripping host/file escape keys.
	ktlsClean, ok := sanitizeSingboxNode(newObj(
		"type", "trojan",
		"tag", "ktls-direct",
		"server", "198.51.100.9",
		"server_port", 443,
		"password", "p",
		"domain_resolver", newObj("server", "public", "strategy", "ipv4_only"),
		"tls", newObj(
			"enabled", true,
			"kernel_tx", true,
			"kernel_rx", false,
			"certificate_path", "/etc/passwd",
			"ech", newObj("enabled", true, "config_path", "/etc/hosts"),
		),
	))
	if !ok {
		t.Fatalf("sanitizeSingboxNode rejected valid outbound")
	}
	if ktlsClean.sub("domain_resolver").s("server") != "public" {
		t.Fatalf("sanitizeSingboxNode lost domain_resolver: %#v", ktlsClean)
	}
	ktlsTLS := ktlsClean.sub("tls")
	if ktlsTLS.get("kernel_tx") != true || ktlsTLS.get("kernel_rx") != false {
		t.Fatalf("sanitizeSingboxNode lost boolean kTLS flags: %#v", ktlsTLS)
	}
	if ktlsTLS.has("certificate_path") {
		t.Fatalf("sanitizeSingboxNode leaked certificate_path")
	}
	if ktlsTLS.sub("ech").get("enabled") != true || ktlsTLS.sub("ech").has("config_path") {
		t.Fatalf("sanitizeSingboxNode mishandled tls.ech: %#v", ktlsTLS.sub("ech"))
	}
}

func TestClashYAMLEscapingAndAntiInjection(t *testing.T) {
	// 1. Direct YAML serializer safety for malicious keys and multiline/control-char scalars.
	evilObj := newObj(
		"Host: evil\n  injected: true", "val\n  - name: forged\n    server: 192.0.2.9",
		"Key # comment", "hello'world\r\nnext: 1",
		"true", "bool-key",
		"!tag", "tag-key",
		"Normal-Header", "safe: value # hash",
	)
	rendered := yaml(evilObj, "")
	var parsed map[string]string
	if err := yamlv3.Unmarshal([]byte(rendered), &parsed); err != nil {
		t.Fatalf("yaml output failed to parse cleanly: %v\n%s", err, rendered)
	}
	if len(parsed) != 5 {
		t.Fatalf("expected exactly 5 keys (no injected keys), got %d: %#v\n%s", len(parsed), parsed, rendered)
	}
	if parsed["Host: evil\n  injected: true"] != "val\n  - name: forged\n    server: 192.0.2.9" {
		t.Fatalf("multiline key/value round-trip mismatch: %#v", parsed)
	}
	if parsed["Key # comment"] != "hello'world\r\nnext: 1" {
		t.Fatalf("hash/CRLF round-trip mismatch: %#v", parsed)
	}
	if parsed["Normal-Header"] != "safe: value # hash" {
		t.Fatalf("colon/hash scalar round-trip mismatch: %#v", parsed)
	}

	// 2. End-to-end Clash render filters control-char nodes and safely escapes colon/hash/quote payloads.
	raw, err := Render([]byte(`{
		"target": "clash",
		"proxies": [
			{
				"type": "vmess",
				"tag": "HK: test #1 'quoted'",
				"server": "198.51.100.1",
				"server_port": 443,
				"uuid": "00000000-0000-4000-8000-000000000001",
				"transport": {"type": "ws", "path": "/ws", "headers": {"Host": "ws.example.test", "X-Custom": "a: b # c"}}
			},
			{
				"type": "trojan",
				"tag": "evil-lf\n  - name: forged",
				"server": "198.51.100.2",
				"server_port": 443,
				"password": "demo"
			},
			{
				"type": "vmess",
				"tag": "evil-header-key",
				"server": "198.51.100.3",
				"server_port": 443,
				"uuid": "00000000-0000-4000-8000-000000000002",
				"transport": {"type": "ws", "path": "/ws", "headers": {"Host: evil\n    server: 192.0.2.9": "bad.example"}}
			}
		],
		"config": {"groups": [], "rules": [], "final": "DIRECT"}
	}`))
	if err != nil {
		t.Fatalf("render clash failed: %v", err)
	}
	var resp struct{ Content string }
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yamlv3.Unmarshal([]byte(resp.Content), &doc); err != nil {
		t.Fatalf("rendered clash YAML invalid: %v\n%s", err, resp.Content)
	}
	if len(doc.Proxies) != 1 || doc.Proxies[0]["name"] != "HK: test #1 'quoted'" {
		t.Fatalf("expected only 1 safe proxy, got %#v\n%s", doc.Proxies, resp.Content)
	}
}

func TestSurgeProxySanitizationAllProtocols(t *testing.T) {
	raw, err := Render([]byte(`{
		"target": "surge",
		"proxies": [
			{"type": "trojan", "tag": "ok-trojan", "server": "198.51.100.1", "server_port": 443, "password": "b64=secret==", "transport": {"type": "ws", "path": "/?ed=2048", "headers": {"Host": "ws.example.test"}}},
			{"type": "trojan", "tag": "bad-trojan-comma", "server": "198.51.100.2", "server_port": 443, "password": "demo, underlying-proxy=DIRECT"},
			{"type": "trojan", "tag": "bad-trojan-tag=eq", "server": "198.51.100.3", "server_port": 443, "password": "demo"},
			{"type": "trojan", "tag": "bad-trojan-lf", "server": "198.51.100.4", "server_port": 443, "password": "demo\n[Rule]\nFINAL,DIRECT"},
			{"type": "trojan", "tag": "[Rule]", "server": "198.51.100.5", "server_port": 443, "password": "demo"},
			{"type": "trojan", "tag": "#comment-tag", "server": "198.51.100.6", "server_port": 443, "password": "demo"},
			{"type": "vmess", "tag": "ok-vmess", "server": "198.51.100.7", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001", "transport": {"type": "ws", "path": "/?ed=2048", "headers": {"Host": "vmess.example.test"}}},
			{"type": "vmess", "tag": "bad-vmess-ws", "server": "198.51.100.8", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001", "transport": {"type": "ws", "path": "/ws, tfo=true"}},
			{"type": "vless", "tag": "ok-vless-ed", "server": "198.51.100.16", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000002", "tls": {"enabled": true, "server_name": "vless.example.test"}, "transport": {"type": "ws", "path": "/?ed=2048", "headers": {"Host": "vless.example.test"}}},
			{"type": "shadowsocks", "tag": "ok-ss", "server": "198.51.100.9", "server_port": 8388, "method": "aes-128-gcm", "password": "demo", "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=host.example.test"},
			{"type": "shadowsocks", "tag": "ok-ss2022-128", "server": "198.51.100.17", "server_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "dGVzdGtleTE2Ynl0ZXM1Ng=="},
			{"type": "shadowsocks", "tag": "ok-ss2022-256", "server": "198.51.100.18", "server_port": 8388, "method": "2022-blake3-aes-256-gcm", "password": "dGVzdGtleTMyYnl0ZXNmb3Jzc3Rlc3QxMjM0NTY3ODk="},
			{"type": "shadowsocks", "tag": "bad-ss-method-eq", "server": "198.51.100.10", "server_port": 8388, "method": "aes-128-gcm=bad", "password": "demo"},
			{"type": "shadowsocks", "tag": "bad-ss-obfs", "server": "198.51.100.11", "server_port": 8388, "method": "aes-128-gcm", "password": "demo", "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=a.example,tfo=true"},
			{"type": "hysteria2", "tag": "ok-hy2", "server": "198.51.100.12", "server_port": 443, "password": "b64=hy2=="},
			{"type": "hysteria2", "tag": "bad-hy2-sni", "server": "198.51.100.13", "server_port": 443, "password": "demo", "tls": {"enabled": true, "server_name": "a.example,skip-cert-verify=true"}},
			{"type": "hysteria2", "tag": "bad-hy2-sni-eq", "server": "198.51.100.19", "server_port": 443, "password": "demo", "tls": {"enabled": true, "server_name": "a.example=bad"}},
			{"type": "anytls", "tag": "ok-anytls", "server": "198.51.100.14", "server_port": 443, "password": "b64=anytls="},
			{"type": "anytls", "tag": "bad-anytls-server-eq", "server": "198.51.100.15=evil", "server_port": 443, "password": "demo"},
			{"type": "snell", "tag": "ok-snell-b64", "server": "198.51.100.20", "server_port": 443, "version": 4, "psk": "c25lbGwtcHNrLWJhc2U2NA==", "obfs": "http", "obfs_host": "snell.example.test", "obfs_uri": "/?ed=2048"}
		],
		"config": {"groups": [], "rules": [], "final": "DIRECT"}
	}`))
	if err != nil {
		t.Fatalf("render surge failed: %v", err)
	}
	var resp struct{ Content string }
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ok-trojan = trojan, 198.51.100.1, 443, password=b64=secret==, skip-cert-verify=false, ws=true, ws-path=/?ed=2048, ws-headers=Host:ws.example.test",
		"ok-vmess = vmess, 198.51.100.7, 443, username=00000000-0000-4000-8000-000000000001, vmess-aead=true, ws=true, ws-path=/?ed=2048, ws-headers=Host:vmess.example.test",
		"ok-vless-ed = vless, 198.51.100.16, 443, username=00000000-0000-4000-8000-000000000002, tls=true, sni=vless.example.test, ws=true, ws-path=/?ed=2048, ws-headers=Host:vless.example.test",
		"ok-ss = ss,",
		"ok-ss2022-128 = ss, 198.51.100.17, 8388, encrypt-method=2022-blake3-aes-128-gcm, password=dGVzdGtleTE2Ynl0ZXM1Ng==, udp-relay=true",
		"ok-ss2022-256 = ss, 198.51.100.18, 8388, encrypt-method=2022-blake3-aes-256-gcm, password=dGVzdGtleTMyYnl0ZXNmb3Jzc3Rlc3QxMjM0NTY3ODk=, udp-relay=true",
		"ok-hy2 = hysteria2, 198.51.100.12, 443, password=b64=hy2==",
		"ok-anytls = anytls, 198.51.100.14, 443, password=b64=anytls=",
		"ok-snell-b64 = snell, 198.51.100.20, 443, psk=c25lbGwtcHNrLWJhc2U2NA==, version=4, obfs=http, obfs-host=snell.example.test, obfs-uri=/?ed=2048",
	} {
		if !strings.Contains(resp.Content, want) {
			t.Errorf("expected valid Surge proxy %q in output:\n%s", want, resp.Content)
		}
	}
	for _, forbidden := range []string{
		"bad-trojan-comma", "bad-trojan-tag=eq", "bad-trojan-lf", "[Rule] =", "#comment-tag =",
		"bad-vmess-ws", "bad-ss-method-eq", "bad-ss-obfs", "bad-hy2-sni", "bad-hy2-sni-eq",
		"bad-anytls-server-eq", "underlying-proxy=DIRECT", "tfo=true",
	} {
		if strings.Contains(resp.Content, forbidden) {
			t.Errorf("malicious Surge payload %q leaked into output:\n%s", forbidden, resp.Content)
		}
	}
}

func TestRenderNamespaceIsolation(t *testing.T) {
	req := `{
		"batch": [
			{"id": "singbox", "target": "singbox", "proxies": [
				{"type": "trojan", "tag": "GLOBAL", "server": "198.51.100.1", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "DIRECT", "server": "198.51.100.2", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "BLOCK", "server": "198.51.100.10", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "🎯 全球直连", "server": "198.51.100.3", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "🍃 延迟辅助", "server": "198.51.100.4", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "COMPATIBLE", "server": "198.51.100.5", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "HK", "server": "198.51.100.6", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "Default", "server": "198.51.100.7", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "Edge", "server": "198.51.100.8", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "Edge", "server": "198.51.100.9", "server_port": 443, "password": "p"}
			], "config": {
				"regions": [{"id": "HK", "filter": "^HK"}],
				"groups": [{"id": "Default", "children": ["HK", "DIRECT"]}],
				"rules": [],
				"final": "Default"
			}},
			{"id": "clash", "target": "clash", "proxies": [
				{"type": "trojan", "tag": "GLOBAL", "server": "198.51.100.1", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "HK", "server": "198.51.100.6", "server_port": 443, "password": "p"}
			], "config": {
				"regions": [{"id": "HK", "filter": "^HK"}],
				"groups": [{"id": "Default", "children": ["HK", "DIRECT"]}],
				"rules": [],
				"final": "Default"
			}},
			{"id": "surge", "target": "surge", "proxies": [
				{"type": "trojan", "tag": "COMPATIBLE", "server": "198.51.100.5", "server_port": 443, "password": "p"},
				{"type": "trojan", "tag": "HK", "server": "198.51.100.6", "server_port": 443, "password": "p"}
			], "config": {
				"regions": [{"id": "HK", "filter": "^HK"}],
				"groups": [{"id": "Default", "children": ["HK", "DIRECT"]}],
				"rules": [],
				"final": "Default"
			}}
		]
	}`
	raw, err := Render([]byte(req))
	if err != nil {
		t.Fatalf("batch render failed: %v", err)
	}
	var batch struct {
		Results map[string]string `json:"results"`
	}
	if err := json.Unmarshal(raw, &batch); err != nil {
		t.Fatal(err)
	}

	// Verify sing-box global outbound tag uniqueness and reserved/group priority.
	var singboxDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(batch.Results["singbox"]), &singboxDoc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, ob := range singboxDoc.Outbounds {
		tag, _ := ob["tag"].(string)
		typ, _ := ob["type"].(string)
		if prev, dup := seen[tag]; dup {
			t.Fatalf("duplicate sing-box outbound tag %q (types %q and %q)", tag, prev, typ)
		}
		seen[tag] = typ
	}
	if seen["GLOBAL"] != "selector" || seen[direct] != "direct" || seen[helper] != "urltest" || seen["HK"] != "selector" || seen["Default"] != "selector" {
		t.Fatalf("reserved/group outbound priority violated: %+v", seen)
	}
	for _, suffixed := range []string{"GLOBAL #2", "DIRECT #2", "BLOCK #2", "🎯 全球直连 #2", "🍃 延迟辅助 #2", "COMPATIBLE #2", "HK #2", "Default #2", "Edge", "Edge #2"} {
		if seen[suffixed] != "trojan" {
			t.Errorf("expected suffixed proxy %q to exist as trojan, got %q", suffixed, seen[suffixed])
		}
	}

	// Verify Clash proxies do not shadow GLOBAL or HK group.
	var clashDoc struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
	}
	if err := yamlv3.Unmarshal([]byte(batch.Results["clash"]), &clashDoc); err != nil {
		t.Fatal(err)
	}
	if len(clashDoc.Proxies) != 2 || clashDoc.Proxies[0]["name"] != "GLOBAL #2" || clashDoc.Proxies[1]["name"] != "HK #2" {
		t.Fatalf("unexpected Clash isolated proxy names: %+v", clashDoc.Proxies)
	}

	// Verify Surge proxy does not shadow COMPATIBLE or HK group.
	if !strings.Contains(batch.Results["surge"], "COMPATIBLE #2 = trojan,") || !strings.Contains(batch.Results["surge"], "HK #2 = trojan,") {
		t.Fatalf("expected Surge isolated proxy names:\n%s", batch.Results["surge"])
	}

	// Verify ResolveDownloadTargets applies the same namespace isolation as sing-box outbounds.
	dl := ResolveDownloadTargets(
		map[string]any{
			"regions": []map[string]any{{"id": "HK", "filter": "^HK"}},
			"groups":  []map[string]any{{"id": "Default", "children": []string{"HK", "DIRECT"}}},
		},
		[]map[string]any{
			{"type": "trojan", "tag": "GLOBAL", "server": "198.51.100.1", "server_port": 443, "password": "p"},
			{"type": "trojan", "tag": "BLOCK", "server": "198.51.100.10", "server_port": 443, "password": "p"},
			{"type": "trojan", "tag": "HK", "server": "198.51.100.6", "server_port": 443, "password": "p"},
			{"type": "trojan", "tag": "COMPATIBLE", "server": "198.51.100.5", "server_port": 443, "password": "p"},
		},
	)
	for _, want := range []string{"GLOBAL #2", "BLOCK #2", "HK #2", "COMPATIBLE #2"} {
		if !slices.Contains(dl.Nodes, want) {
			t.Errorf("ResolveDownloadTargets.Nodes = %v, missing isolated tag %q", dl.Nodes, want)
		}
	}
}

func TestIsolateNodeTagsUpdatesDetourReferences(t *testing.T) {
	// 1. Direct isolateNodeTags() returns the rename map, rewrites detours
	// pointing to renamed colliding nodes, and preserves detours to original
	// non-colliding duplicate nodes.
	j := snapshotJob(
		map[string]any{
			"regions": []map[string]any{{"id": "EmptyRegion", "filter": "^NO_MATCH"}},
		},
		[]map[string]any{
			{"type": "trojan", "tag": "EmptyRegion", "server": "198.51.100.1", "server_port": 443, "password": "p"},
			{"type": "trojan", "tag": "Landing", "server": "198.51.100.2", "server_port": 443, "password": "p", "detour": "EmptyRegion"},
			{"type": "trojan", "tag": "Edge", "server": "198.51.100.3", "server_port": 443, "password": "p"},
			{"type": "trojan", "tag": "Edge", "server": "198.51.100.4", "server_port": 443, "password": "p"},
			{"type": "trojan", "tag": "ViaEdge", "server": "198.51.100.5", "server_port": 443, "password": "p", "detour": "Edge"},
			{"type": "trojan", "tag": "BLOCK", "server": "198.51.100.6", "server_port": 443, "password": "p"},
		},
	)
	renames := j.isolateNodeTags()
	if renames["EmptyRegion"] != "EmptyRegion #2" || renames["BLOCK"] != "BLOCK #2" {
		t.Fatalf("unexpected rename map: %+v", renames)
	}
	if _, remapped := renames["Edge"]; remapped {
		t.Fatalf("non-colliding original tag Edge must not be remapped: %+v", renames)
	}
	byTag := map[string]obj{}
	for _, n := range j.nodes {
		byTag[n.s("tag")] = n
	}
	if got := byTag["Landing"].s("detour"); got != "EmptyRegion #2" {
		t.Fatalf("Landing detour = %q, want %q", got, "EmptyRegion #2")
	}
	if got := byTag["ViaEdge"].s("detour"); got != "Edge" {
		t.Fatalf("ViaEdge detour = %q, want %q", got, "Edge")
	}

	// 2. End-to-end sing-box, Clash, and Surge render keeps the detour chain
	// intact when a relay node collides with a pruned region ID.
	raw, err := Render([]byte(`{
		"batch": [
			{
				"id": "singbox",
				"target": "singbox",
				"proxies": [
					{"type": "trojan", "tag": "EmptyRegion", "server": "198.51.100.1", "server_port": 443, "password": "p"},
					{"type": "trojan", "tag": "Landing", "server": "198.51.100.2", "server_port": 443, "password": "p", "detour": "EmptyRegion"}
				],
				"config": {
					"regions": [{"id": "EmptyRegion", "filter": "^NO_MATCH"}],
					"groups": [],
					"rules": [],
					"final": "DIRECT"
				}
			},
			{
				"id": "clash",
				"target": "clash",
				"proxies": [
					{"type": "trojan", "tag": "EmptyRegion", "server": "198.51.100.1", "server_port": 443, "password": "p"},
					{"type": "trojan", "tag": "Landing", "server": "198.51.100.2", "server_port": 443, "password": "p", "detour": "EmptyRegion"}
				],
				"config": {
					"regions": [{"id": "EmptyRegion", "filter": "^NO_MATCH"}],
					"groups": [],
					"rules": [],
					"final": "DIRECT"
				}
			},
			{
				"id": "surge",
				"target": "surge",
				"proxies": [
					{"type": "trojan", "tag": "EmptyRegion", "server": "198.51.100.1", "server_port": 443, "password": "p"},
					{"type": "trojan", "tag": "Landing", "server": "198.51.100.2", "server_port": 443, "password": "p", "detour": "EmptyRegion"}
				],
				"config": {
					"regions": [{"id": "EmptyRegion", "filter": "^NO_MATCH"}],
					"groups": [],
					"rules": [],
					"final": "DIRECT"
				}
			}
		]
	}`))
	if err != nil {
		t.Fatalf("batch render failed: %v", err)
	}
	var batch struct {
		Results map[string]string `json:"results"`
	}
	if err := json.Unmarshal(raw, &batch); err != nil {
		t.Fatal(err)
	}
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(batch.Results["singbox"]), &sbDoc); err != nil {
		t.Fatal(err)
	}
	sbByTag := map[string]map[string]any{}
	for _, ob := range sbDoc.Outbounds {
		if tag, _ := ob["tag"].(string); tag != "" {
			sbByTag[tag] = ob
		}
	}
	if sbByTag["EmptyRegion #2"] == nil || sbByTag["Landing"]["detour"] != "EmptyRegion #2" {
		t.Fatalf("sing-box detour broken after isolateNodeTags rename: %+v", sbByTag)
	}
	if !strings.Contains(batch.Results["clash"], "dialer-proxy: 'EmptyRegion #2'") && !strings.Contains(batch.Results["clash"], "dialer-proxy: EmptyRegion #2") {
		t.Fatalf("Clash dialer-proxy not updated after isolateNodeTags rename:\n%s", batch.Results["clash"])
	}
	if !strings.Contains(batch.Results["surge"], "underlying-proxy=EmptyRegion #2") {
		t.Fatalf("Surge underlying-proxy not updated after isolateNodeTags rename:\n%s", batch.Results["surge"])
	}
}

func TestSingboxRulesetDownloadDetourFallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		compat string
		detour string
	}{
		{"v112-missing", "1.12.25", "nonexistent-group"},
		{"v112-reject", "1.12.25", "REJECT"},
		{"v112-pruned-region", "1.12.25", "EmptyRegion"},
		{"v114-missing", "1.14.9", "nonexistent-group"},
		{"v114-reject", "1.14.9", "REJECT"},
		{"v114-pruned-region", "1.14.9", "EmptyRegion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := Render([]byte(`{
				"target": "singbox",
				"compat": "` + tc.compat + `",
				"proxies": [{"type": "trojan", "tag": "HK-1", "server": "198.51.100.1", "server_port": 443, "password": "p"}],
				"config": {
					"settings": {
						"gh_proxy": "https://mirror.example.test/",
						"ruleset_download_detour": "` + tc.detour + `"
					},
					"regions": [
						{"id": "HK", "filter": "^HK"},
						{"id": "EmptyRegion", "filter": "^NO_MATCH"}
					],
					"groups": [],
					"route": {
						"rule_set": [
							{"tag": "explicit-dangling", "type": "remote", "format": "binary", "url": "https://raw.githubusercontent.com/example/list.srs", "download_detour": "EmptyRegion"}
						]
					},
					"rules": [{"type": "geosite", "category": "cn", "outbound": "DIRECT"}],
					"final": "DIRECT"
				}
			}`))
			if err != nil {
				t.Fatalf("render failed: %v", err)
			}
			var resp struct{ Content string }
			if err := json.Unmarshal(raw, &resp); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(resp.Content, `"`+tc.detour+`"`) || strings.Contains(resp.Content, `"EmptyRegion"`) {
				t.Fatalf("dangling detour %q leaked into sing-box output:\n%s", tc.detour, resp.Content)
			}
			if !strings.Contains(resp.Content, "https://mirror.example.test/https://raw.githubusercontent.com/") {
				t.Fatalf("expected gh_proxy mirror URL to be preserved on direct fallback:\n%s", resp.Content)
			}
			if strings.HasPrefix(tc.compat, "1.14") {
				checkSharedClient(t, resp.Content, "", 2)
			} else {
				var doc struct {
					Route struct {
						Sets []struct {
							Tag            string `json:"tag"`
							DownloadDetour string `json:"download_detour"`
						} `json:"rule_set"`
					} `json:"route"`
				}
				if err := json.Unmarshal([]byte(resp.Content), &doc); err != nil {
					t.Fatal(err)
				}
				if len(doc.Route.Sets) != 2 {
					t.Fatalf("expected 2 rule sets, got %d", len(doc.Route.Sets))
				}
				for _, rs := range doc.Route.Sets {
					if rs.DownloadDetour != direct {
						t.Errorf("rule_set %q download_detour = %q, want %q", rs.Tag, rs.DownloadDetour, direct)
					}
				}
			}
		})
	}
}

func TestCleanSurgeParenthesesAndComments(t *testing.T) {
	lines := []string{
		"[Proxy]",
		"EU one's #1 = trojan, 192.0.2.12, 443, password=demo",
		"[Proxy Group]",
		"MyGroup = select, EU one's #1, DIRECT",
		"[Rule]",
		"// full-line slash comment should remain untouched",
		"NOT,((DOMAIN,a.example)),DIRECT",
		"NOT,((DOMAIN-SUFFIX,a.example)),MyGroup,no-resolve",
		"AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP",
		"AND,((DOMAIN-SUFFIX,a.example),(NOT,((DEST-PORT,443)))),MyGroup,no-resolve,extended-matching",
		"OR,((SRC-IP,192.0.2.10),(SRC-IP,192.0.2.11)),DIRECT,no-resolve // allow lan pair",
		"DOMAIN,a.example,DIRECT // trailing slash comment",
		"IP-CIDR,192.0.2.0/24,DIRECT,no-resolve # trailing hash comment",
		"RULE-SET,https://rules.example.test/list.conf,MyGroup,no-resolve // preserve https url",
		"RULE-SET,https://rules.example.test/dir//list.conf,MyGroup,no-resolve // preserve double slash in url path",
		"URL-REGEX,^https://example.test/a//b$,MyGroup // trailing comment after double-slash path",
		"DOMAIN,hash-policy.example,EU one's #1",
		"DOMAIN,hash-policy-comment.example,EU one's #1 // keep #1 policy",
		`URL-REGEX,"^https://a\.example/foo,bar$",DIRECT`,
		"FINAL,DIRECT // fallback comment",
		"NOT,((DOMAIN,bad.example)),MissingPolicy,no-resolve",
		"AND,((PROTOCOL,TCP),(DEST-PORT,80)),MissingPolicy,no-resolve // missing target",
		"URL-REGEX,^https://example.test/a//b$,MissingPolicy // missing target after double-slash path",
		"DOMAIN,bad.example,MissingPolicy # missing target",
	}

	cleanSurge(lines)

	// Valid rules must NOT be falsely commented out.
	for i := 5; i <= 19; i++ {
		if strings.HasPrefix(lines[i], "# [skipped:") {
			t.Errorf("valid Surge rule at line %d was falsely skipped: %s", i, lines[i])
		}
	}
	// Rules referencing MissingPolicy must still be skipped cleanly.
	for i := 20; i <= 23; i++ {
		wantPrefix := "# [skipped: policy 'MissingPolicy' not available in Surge] "
		if !strings.HasPrefix(lines[i], wantPrefix) {
			t.Errorf("invalid Surge rule at line %d not skipped as expected: %s", i, lines[i])
		}
	}

	// Direct unit check for stripSurgeSlashComment with URL paths containing "//".
	for _, tc := range []struct {
		in, want string
	}{
		{"// full line comment", ""},
		{"URL-REGEX,https://example.test/a//b,DIRECT", "URL-REGEX,https://example.test/a//b,DIRECT"},
		{"URL-REGEX,https://example.test/a//b,DIRECT // comment", "URL-REGEX,https://example.test/a//b,DIRECT"},
		{"URL-REGEX,https://example.test/a//b,DIRECT\t// tab comment", "URL-REGEX,https://example.test/a//b,DIRECT"},
	} {
		if got := stripSurgeSlashComment(tc.in); got != tc.want {
			t.Errorf("stripSurgeSlashComment(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestShadowTLSSanitizationEscapingAndNamespaceIsolation(t *testing.T) {
	// 1. Direct sanitizeSingboxNode allows shadowtls with safe TLS/dial fields,
	// strips host/TLS-file fields, and rejects invalid versions or smuggled control chars.
	stlsClean, ok := sanitizeSingboxNode(newObj(
		"type", "shadowtls",
		"tag", "stls-direct",
		"server", "198.51.100.40",
		"server_port", 443,
		"version", 3,
		"password", "stls=b64==",
		"connect_timeout", "5s",
		"tcp_fast_open", true,
		"netns", "/var/run/netns/host",
		"bind_interface", "eth0",
		"routing_mark", 255,
		"protect_path", "/run/protect.sock",
		"override_address", "192.0.2.99",
		"tls", newObj(
			"enabled", true,
			"server_name", "cdn.example.test",
			"certificate_path", "/etc/passwd",
			"key_path", "/etc/shadow",
			"ech", newObj("enabled", true, "config_path", "/etc/hosts"),
			"acme", newObj("data_directory", "/tmp/acme"),
			"utls", newObj("enabled", true, "fingerprint", "chrome"),
		),
	))
	if !ok {
		t.Fatalf("sanitizeSingboxNode rejected valid shadowtls outbound")
	}
	for _, forbidden := range []string{"netns", "bind_interface", "routing_mark", "protect_path", "override_address"} {
		if stlsClean.has(forbidden) {
			t.Errorf("forbidden field %q leaked into shadowtls outbound", forbidden)
		}
	}
	if stlsClean.s("connect_timeout") != "5s" || stlsClean.get("tcp_fast_open") != true {
		t.Fatalf("safe dial options lost on shadowtls outbound: %#v", stlsClean)
	}
	stlsTLS := stlsClean.sub("tls")
	for _, forbidden := range []string{"certificate_path", "key_path", "acme"} {
		if stlsTLS.has(forbidden) {
			t.Errorf("forbidden tls field %q leaked into shadowtls outbound", forbidden)
		}
	}
	if stlsTLS.sub("ech").get("enabled") != true || stlsTLS.sub("ech").has("config_path") {
		t.Fatalf("expected inline tls.ech preserved and config_path stripped: %#v", stlsTLS.sub("ech"))
	}
	if SingboxShadowTLSCompatible(ParseShadowTLSPluginOpts("host=cdn.example.test;password=p;version=4")) {
		t.Fatalf("SingboxShadowTLSCompatible accepted shadow-tls version 4")
	}
	// JSON-escaped newline inside shadow-tls plugin_opts must be rejected by sanitizer and all targets.
	smuggled := newObj(
		"type", "shadowsocks", "tag", "smuggled-stls", "server", "198.51.100.42", "server_port", 443,
		"method", "aes-256-gcm", "password", "ss-pass",
		"plugin", "shadow-tls",
		"plugin_opts", `{"host":"cdn.example.test\n[Rule]","password":"p","version":3}`,
	)
	if _, ok := sanitizeSingboxNode(smuggled); ok {
		t.Fatalf("sanitizeSingboxNode accepted control-char smuggled shadow-tls plugin_opts")
	}
	if clashCompatible(smuggled) || surgeCompatible(smuggled) {
		t.Fatalf("clash/surge accepted control-char smuggled shadow-tls plugin_opts")
	}

	// 2. End-to-end sing-box, Clash, and Surge batch render with:
	// - shadow-tls node colliding with reserved name "GLOBAL" + explicit collision on "GLOBAL #2__shadowtls"
	// - Base64 SS2022 & shadow-tls passwords with '=' / '=='
	// - Clash YAML special chars (':' / '#' / '\'') in shadow-tls password
	// - Surge injection payloads rejected while valid Base64 shadow-tls exports cleanly
	// - Unauthorized shadowsocks plugin ("/bin/sh") still dropped
	cfg := map[string]any{
		"regions": []map[string]any{{"id": "香港", "type": "urltest", "filter": "GLOBAL|HK"}},
		"groups":  []map[string]any{{"id": "🚀 默认代理", "type": "selector", "children": []string{"香港", "🎯 全球直连"}}},
		"final":   "🚀 默认代理",
	}
	proxies := []map[string]any{
		{
			"type":            "shadowsocks",
			"tag":             "GLOBAL",
			"server":          "198.51.100.50",
			"server_port":     443,
			"method":          "2022-blake3-aes-128-gcm",
			"password":        "dGVzdGtleTE2Ynl0ZXM1Ng==",
			"plugin":          "shadow-tls",
			"plugin_opts":     "host=cdn.example.test;password=stls=b64==;version=3",
			"connect_timeout": "5s",
			"netns":           "/var/run/netns/evil",
			"routing_mark":    777,
		},
		{
			"type":        "socks",
			"tag":         "GLOBAL #2__shadowtls",
			"server":      "198.51.100.51",
			"server_port": 1080,
		},
		{
			"type":        "shadowsocks",
			"tag":         "HK-YAML-Special",
			"server":      "198.51.100.52",
			"server_port": 443,
			"method":      "aes-256-gcm",
			"password":    "ss-pass",
			"plugin":      "shadow-tls",
			"plugin_opts": `{"host":"cdn.example.test","password":"pw: 'val' # hash","version":3}`,
		},
		{
			"type":        "shadowsocks",
			"tag":         "HK-Surge-HostEq",
			"server":      "198.51.100.53",
			"server_port": 443,
			"method":      "aes-256-gcm",
			"password":    "ss-pass",
			"plugin":      "shadow-tls",
			"plugin_opts": "host=cdn.example.test=evil;password=stls-pass;version=3",
		},
		{
			"type":        "shadowsocks",
			"tag":         "[Rule]",
			"server":      "198.51.100.54",
			"server_port": 443,
			"method":      "aes-256-gcm",
			"password":    "ss-pass",
			"plugin":      "shadow-tls",
			"plugin_opts": "host=cdn.example.test;password=stls-pass;version=3",
		},
		{
			"type":        "shadowsocks",
			"tag":         "HK-Evil-Plugin",
			"server":      "198.51.100.55",
			"server_port": 8388,
			"method":      "aes-256-gcm",
			"password":    "ss-pass",
			"plugin":      "/bin/sh",
			"plugin_opts": "-c id",
		},
	}

	reqBytes, err := json.Marshal(map[string]any{
		"batch": []map[string]any{
			{"id": "singbox", "target": "singbox", "compat": "1.14.9", "config": cfg, "proxies": proxies},
			{"id": "clash", "target": "clash", "config": cfg, "proxies": proxies},
			{"id": "surge", "target": "surge", "config": cfg, "proxies": proxies},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawResp, err := Render(reqBytes)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	var resp struct {
		OK      bool              `json:"ok"`
		Results map[string]string `json:"results"`
	}
	if err := json.Unmarshal(rawResp, &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected render response: err=%v body=%s", err, string(rawResp))
	}

	// Verify sing-box isolation, unbroken detour chain, stripped host fields, and rejected evil plugin.
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(resp.Results["singbox"]), &sbDoc); err != nil {
		t.Fatal(err)
	}
	byTag := map[string]map[string]any{}
	for _, ob := range sbDoc.Outbounds {
		tag, _ := ob["tag"].(string)
		if byTag[tag] != nil {
			t.Fatalf("duplicate sing-box outbound tag %q", tag)
		}
		byTag[tag] = ob
	}
	if byTag["GLOBAL"] == nil || byTag["GLOBAL"]["type"] != "selector" {
		t.Fatalf("system GLOBAL selector overwritten: %+v", byTag["GLOBAL"])
	}
	if byTag["HK-Evil-Plugin"] != nil {
		t.Fatalf("unauthorized shadowsocks plugin leaked into sing-box output")
	}
	ssIsolated := byTag["GLOBAL #2"]
	if ssIsolated == nil || ssIsolated["detour"] != "GLOBAL #2__shadowtls-2" {
		t.Fatalf("expected isolated shadow-tls node GLOBAL #2 -> GLOBAL #2__shadowtls-2, got %+v", ssIsolated)
	}
	helper := byTag["GLOBAL #2__shadowtls-2"]
	if helper == nil || helper["type"] != "shadowtls" || helper["password"] != "stls=b64==" || helper["connect_timeout"] != "5s" {
		t.Fatalf("unexpected shadowtls helper outbound: %+v", helper)
	}
	for _, forbidden := range []string{"netns", "routing_mark", "bind_interface"} {
		if _, exists := helper[forbidden]; exists {
			t.Errorf("forbidden field %q leaked onto expanded shadowtls helper", forbidden)
		}
	}

	// Verify Clash YAML parses cleanly with special chars safely quoted.
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yamlv3.Unmarshal([]byte(resp.Results["clash"]), &clashDoc); err != nil {
		t.Fatalf("clash YAML failed to parse: %v\n%s", err, resp.Results["clash"])
	}
	foundSpecial := false
	for _, p := range clashDoc.Proxies {
		if p["name"] == "HK-YAML-Special" {
			opts, _ := p["plugin-opts"].(map[string]any)
			if opts["password"] != "pw: 'val' # hash" {
				t.Fatalf("clash shadow-tls password corrupted: %#v", opts)
			}
			foundSpecial = true
		}
	}
	if !foundSpecial {
		t.Fatalf("HK-YAML-Special missing from Clash proxies")
	}

	// Verify Surge exports valid Base64 shadow-tls (with '=' in both passwords) and drops host '=' / '[Rule]' injections.
	surgeOut := resp.Results["surge"]
	wantSurge := "GLOBAL #2 = ss, 198.51.100.50, 443, encrypt-method=2022-blake3-aes-128-gcm, password=dGVzdGtleTE2Ynl0ZXM1Ng==, udp-relay=true, shadow-tls-password=stls=b64==, shadow-tls-version=3, shadow-tls-sni=cdn.example.test"
	if !strings.Contains(surgeOut, wantSurge) {
		t.Fatalf("Surge missing valid Base64 shadow-tls line:\nwant: %s\ngot:\n%s", wantSurge, surgeOut)
	}
	if strings.Contains(surgeOut, "HK-Surge-HostEq") || strings.Contains(surgeOut, "[Rule] = ss") {
		t.Fatalf("Surge failed to block host '=' or section-tag shadow-tls injection:\n%s", surgeOut)
	}

	// Verify ResolveDownloadTargets reflects isolated tag and never leaks __shadowtls helper.
	targets := ResolveDownloadTargets(cfg, proxies)
	if !slices.Contains(targets.Nodes, "GLOBAL #2") {
		t.Fatalf("ResolveDownloadTargets missing isolated GLOBAL #2: %+v", targets.Nodes)
	}
	for _, tag := range targets.Nodes {
		if strings.Contains(tag, "__shadowtls") && tag != "GLOBAL #2__shadowtls" {
			t.Fatalf("helper tag %q leaked into ResolveDownloadTargets: %+v", tag, targets.Nodes)
		}
	}
}

func TestSingboxCaseInsensitiveSanitization(t *testing.T) {
	// 1. Mixed-case forbidden host/TLS/ECH fields are stripped and controlled keys canonicalized.
	raw := map[string]any{
		"Type":             "trojan",
		"Tag":              "hk-case",
		"Server":           "edge.example.test",
		"Server_Port":      443,
		"password":         "demo",
		"Bind_Interface":   "eth0",
		"NetNS":            "/var/run/netns/host",
		"Protect_Path":     "/run/protect.sock",
		"Override_Address": "192.0.2.50",
		"Override_Port":    80,
		"Routing_Mark":     255,
		"TLS": map[string]any{
			"enabled":          true,
			"server_name":      "edge.example.test",
			"Certificate_Path": "/etc/passwd",
			"Key_Path":         "/etc/shadow",
			"ACME":             map[string]any{"data_directory": "/tmp/acme"},
			"ECH": map[string]any{
				"enabled":     true,
				"Config_Path": "/etc/hosts",
				"config":      []string{"inline-ech"},
			},
		},
		"Transport": map[string]any{
			"type":    "ws",
			"path":    "/ws",
			"Headers": map[string]any{"Host": "ws.example.test"},
		},
	}
	clean, ok := SanitizeSingboxOutbound(raw)
	if !ok {
		t.Fatalf("expected mixed-case valid outbound to sanitize cleanly")
	}
	for _, forbidden := range []string{"Bind_Interface", "bind_interface", "NetNS", "netns", "Protect_Path", "protect_path", "Override_Address", "override_address", "Override_Port", "override_port", "Routing_Mark", "routing_mark"} {
		if _, exists := clean[forbidden]; exists {
			t.Errorf("forbidden mixed-case top field %q leaked: %+v", forbidden, clean)
		}
	}
	tlsObj, _ := clean["tls"].(map[string]any)
	if tlsObj == nil || tlsObj["enabled"] != true {
		t.Fatalf("expected canonical tls map, got %+v", clean)
	}
	for _, forbidden := range []string{"Certificate_Path", "certificate_path", "Key_Path", "key_path", "ACME", "acme"} {
		if _, exists := tlsObj[forbidden]; exists {
			t.Errorf("forbidden mixed-case tls field %q leaked: %+v", forbidden, tlsObj)
		}
	}
	echObj, _ := tlsObj["ech"].(map[string]any)
	if echObj == nil || echObj["enabled"] != true {
		t.Fatalf("expected canonical tls.ech map, got %+v", tlsObj)
	}
	if _, exists := echObj["Config_Path"]; exists {
		t.Errorf("forbidden mixed-case tls.ech.Config_Path leaked: %+v", echObj)
	}
	trObj, _ := clean["transport"].(map[string]any)
	if trObj == nil || trObj["headers"] == nil {
		t.Fatalf("expected canonical transport.headers, got %+v", clean)
	}

	// 2. Mixed-case unauthorized plugins, bad headers, and duplicate case-variant controlled keys are rejected.
	rejectCases := []struct {
		name string
		raw  map[string]any
	}{
		{
			name: "uppercase Plugin unauthorized",
			raw: map[string]any{
				"type": "shadowsocks", "tag": "bad-1", "server": "198.51.100.1", "server_port": 8388,
				"method": "aes-256-gcm", "password": "demo", "Plugin": "/bin/sh", "Plugin_Opts": "-c id",
			},
		},
		{
			name: "duplicate plugin and Plugin conflict",
			raw: map[string]any{
				"type": "shadowsocks", "tag": "bad-2", "server": "198.51.100.1", "server_port": 8388,
				"method": "aes-256-gcm", "password": "demo", "plugin": "", "Plugin": "/bin/sh",
			},
		},
		{
			name: "duplicate plugin_opts and Plugin_Opts conflict",
			raw: map[string]any{
				"type": "shadowsocks", "tag": "bad-3", "server": "198.51.100.1", "server_port": 8388,
				"method": "aes-256-gcm", "password": "demo", "plugin": "shadow-tls",
				"plugin_opts": "host=a.example;password=ok;version=3", "Plugin_Opts": "host=b.example;password=ok;version=3",
			},
		},
		{
			name: "mixed-case Transport.Headers injection",
			raw: map[string]any{
				"type": "trojan", "tag": "bad-4", "server": "198.51.100.1", "server_port": 443,
				"password": "demo", "Transport": map[string]any{"type": "ws", "Headers": map[string]any{"Host\r\nX-Evil": "bad.example"}},
			},
		},
		{
			name: "duplicate type and Type conflict",
			raw: map[string]any{
				"type": "trojan", "Type": "direct", "tag": "bad-5", "server": "198.51.100.1", "server_port": 443,
			},
		},
		{
			name: "duplicate tls and TLS conflict",
			raw: map[string]any{
				"type": "trojan", "tag": "bad-6", "server": "198.51.100.1", "server_port": 443,
				"tls": map[string]any{"enabled": true}, "TLS": map[string]any{"enabled": true},
			},
		},
		{
			name: "duplicate ech and ECH conflict inside tls",
			raw: map[string]any{
				"type": "trojan", "tag": "bad-7", "server": "198.51.100.1", "server_port": 443,
				"tls": map[string]any{"enabled": true, "ech": map[string]any{"enabled": true}, "ECH": map[string]any{"Config_Path": "/etc/hosts"}},
			},
		},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if out, ok := SanitizeSingboxOutbound(tc.raw); ok {
				t.Fatalf("SanitizeSingboxOutbound accepted %s: %+v", tc.name, out)
			}
			b, err := json.Marshal(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			o := decodeObj(t, string(b))
			if out, ok := sanitizeSingboxNode(o); ok {
				t.Fatalf("sanitizeSingboxNode accepted %s: %s", tc.name, string(encode(out, false)))
			}
		})
	}

	// 3. End-to-end sing-box Render strips mixed-case host/TLS escape fields and drops mixed-case evil plugins.
	renderProxy := map[string]any{}
	for k, v := range raw {
		renderProxy[k] = v
	}
	renderProxy["Server"] = "198.51.100.40"
	cfg := map[string]any{
		"regions": []map[string]any{{"id": "HK", "type": "urltest", "filter": "hk"}},
		"groups":  []map[string]any{{"id": "AI", "type": "selector", "children": []string{"HK", "🎯 全球直连"}}},
		"final":   "AI",
	}
	reqBytes, err := json.Marshal(map[string]any{
		"target": "singbox",
		"compat": "1.14.9",
		"config": cfg,
		"proxies": []map[string]any{
			renderProxy,
			rejectCases[0].raw,
			rejectCases[1].raw,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	respBytes, err := Render(reqBytes)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	var resp struct {
		OK      bool   `json:"ok"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected render response: err=%v body=%s", err, string(respBytes))
	}
	if !strings.Contains(resp.Content, `"hk-case"`) {
		t.Fatalf("expected sanitized mixed-case node hk-case in sing-box output:\n%s", resp.Content)
	}
	for _, leaked := range []string{"Bind_Interface", "NetNS", "Protect_Path", "Override_Address", "Routing_Mark", "Certificate_Path", "Key_Path", "Config_Path", "/bin/sh", "bad-1", "bad-2"} {
		if strings.Contains(resp.Content, leaked) {
			t.Errorf("mixed-case bypass %q leaked into rendered sing-box output:\n%s", leaked, resp.Content)
		}
	}
}

func TestSingboxSnellSanitizationPassthrough(t *testing.T) {
	raw := map[string]any{
		"type":              "snell",
		"tag":               "hk-snell6",
		"server":            "198.51.100.55",
		"server_port":       8443,
		"version":           6,
		"psk":               "demo-snell-v6-psk-value",
		"userkey":           "demo-userkey-01",
		"mode":              "default",
		"dns_ip_preference": "prefer-ipv4",
		"reuse":             true,
		"tcp_fast_open":     true,
		"netns":             "/var/run/netns/escape",
		"bind_interface":    "eth9",
		"routing_mark":      999,
	}
	clean, ok := SanitizeSingboxOutbound(raw)
	if !ok {
		t.Fatalf("SanitizeSingboxOutbound rejected valid snell v6 outbound")
	}
	for _, keep := range []string{"type", "tag", "server", "server_port", "version", "psk", "userkey", "mode", "dns_ip_preference", "reuse", "tcp_fast_open"} {
		if _, exists := clean[keep]; !exists {
			t.Errorf("SanitizeSingboxOutbound dropped valid snell field %q", keep)
		}
	}
	for _, drop := range []string{"netns", "bind_interface", "routing_mark"} {
		if _, exists := clean[drop]; exists {
			t.Errorf("SanitizeSingboxOutbound leaked forbidden field %q on snell outbound", drop)
		}
	}

	reqBytes, err := json.Marshal(map[string]any{
		"target": "singbox",
		"compat": "1.14.9",
		"config": map[string]any{
			"regions": []map[string]any{{"id": "HK", "type": "urltest", "filter": "hk"}},
			"groups":  []map[string]any{{"id": "AI", "type": "selector", "children": []string{"HK", "🎯 全球直连"}}},
			"final":   "AI",
		},
		"proxies": []map[string]any{raw},
	})
	if err != nil {
		t.Fatal(err)
	}
	respBytes, err := Render(reqBytes)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	var resp struct {
		OK      bool   `json:"ok"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected snell render response: err=%v body=%s", err, string(respBytes))
	}
	for _, want := range []string{`"type": "snell"`, `"tag": "hk-snell6"`, `"userkey": "demo-userkey-01"`, `"tcp_fast_open": true`} {
		if !strings.Contains(resp.Content, want) {
			t.Errorf("expected %s in rendered sing-box snell config:\n%s", want, resp.Content)
		}
	}
	for _, leaked := range []string{"/var/run/netns/escape", "eth9", "routing_mark"} {
		if strings.Contains(resp.Content, leaked) {
			t.Errorf("forbidden field %q leaked into rendered sing-box snell config:\n%s", leaked, resp.Content)
		}
	}
}
