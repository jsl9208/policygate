package nodeparser

import (
	"path/filepath"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

func TestClashAndBuildRejectControlCharsAndHeaderInjection(t *testing.T) {
	// Clash WS header injection via newline / colon in header key or newline in value must be rejected.
	for _, tc := range []struct {
		name    string
		headers api.M
		edh     string
	}{
		{"colon-in-key", api.M{"Host: evil": "a.example"}, ""},
		{"newline-in-key", api.M{"Host\n  server": "a.example"}, ""},
		{"newline-in-val", api.M{"Host": "a.example\r\nX-Injected: 1"}, ""},
		{"non-string-val", api.M{"Host": api.M{"nested": "bad"}}, ""},
		{"newline-in-edh", api.M{"Host": "a.example"}, "Sec-WebSocket-Protocol\nfoo: bar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wsOpts := api.M{"path": "/ws", "headers": tc.headers}
			if tc.edh != "" {
				wsOpts["early-data-header-name"] = tc.edh
			}
			got := Clash(api.M{
				"type":    "vmess",
				"name":    "ws-node",
				"server":  "a.example",
				"port":    443,
				"uuid":    "00000000-0000-4000-8000-000000000001",
				"network": "ws",
				"ws-opts": wsOpts,
			})
			if got != nil {
				t.Fatalf("expected Clash() to reject %s, got %+v", tc.name, got)
			}
		})
	}

	// Build() must reject control characters in all string fields, not just tag/server.
	for _, tc := range []struct {
		name string
		m    api.M
	}{
		{"password-lf", api.M{"type": "trojan", "tag": "t", "server": "a.example", "server_port": 443, "password": "a\nb"}},
		{"sni-cr", api.M{"type": "trojan", "tag": "t", "server": "a.example", "server_port": 443, "password": "p", "sni": "a.example\r"}},
		{"ws-path-esc", api.M{"type": "trojan", "tag": "t", "server": "a.example", "server_port": 443, "password": "p", "transport_type": "ws", "ws_path": "/ws\x1b[31m"}},
		{"tag-lsep", api.M{"type": "trojan", "tag": "t\u2028bad", "server": "a.example", "server_port": 443, "password": "p"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Build(tc.m, nil); got != nil {
				t.Fatalf("expected Build() to reject %s, got %+v", tc.name, got)
			}
		})
	}
}

func TestMergeRecordsNamespaceIsolationAndCacheSanitization(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &api.State{PolicyStore: st}
	writeData := func(file, data string) {
		t.Helper()
		if e := store.AtomicWrite(filepath.Join(st.DataDir, file), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	writeSecret := func(file, data string) {
		t.Helper()
		if e := store.AtomicWrite(filepath.Join(st.SecretsDir, file), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	writeData("policy.yaml", `regions:
  list:
    - name: 香港
      filter: "^HK"
scenes:
  - name: "🚀 默认代理"
    options: ["香港", "DIRECT"]
routes: []
final: "🚀 默认代理"
`)
	writeSecret("nodes.json", `{"nodes":[]}`)
	writeSecret("subscriptions.json", `{"subscriptions":[{"id":"ext","name":"External"}]}`)
	writeSecret(Cache("ext"), `[
		{"type":"trojan","tag":"GLOBAL","server":"a.example","server_port":443,"password":"p","netns":"/proc/1/ns/net","tls":{"enabled":true,"certificate_path":"/etc/passwd"}},
		{"type":"trojan","tag":"DIRECT","server":"a.example","server_port":443,"password":"p"},
		{"type":"trojan","tag":"BLOCK","server":"a.example","server_port":443,"password":"p"},
		{"type":"trojan","tag":"🍃 延迟辅助","server":"a.example","server_port":443,"password":"p"},
		{"type":"trojan","tag":"COMPATIBLE","server":"a.example","server_port":443,"password":"p"},
		{"type":"trojan","tag":"香港","server":"a.example","server_port":443,"password":"p"},
		{"type":"trojan","tag":"🚀 默认代理","server":"a.example","server_port":443,"password":"p"},
		{"type":"trojan","tag":"relay-child","server":"b.example","server_port":443,"password":"p","detour":"香港"}
	]`)

	inv, err := SnapshotWithSources(s)
	if err != nil {
		t.Fatalf("SnapshotWithSources failed: %v", err)
	}
	wantTags := []string{
		"GLOBAL #2",
		"DIRECT #2",
		"BLOCK #2",
		"🍃 延迟辅助 #2",
		"COMPATIBLE #2",
		"香港 #2",
		"🚀 默认代理 #2",
		"relay-child",
	}
	if len(inv.Nodes) != len(wantTags) {
		t.Fatalf("expected %d nodes, got %d", len(wantTags), len(inv.Nodes))
	}
	for i, want := range wantTags {
		got := api.S(inv.Nodes[i], "tag")
		if got != want {
			t.Errorf("node[%d].tag = %q, want %q", i, got, want)
		}
		if !inv.Subscribed[got] {
			t.Errorf("node %q missing from Subscribed map", got)
		}
	}
	// Cache sanitization must strip netns and tls.certificate_path even from legacy cached files.
	if _, exists := inv.Nodes[0]["netns"]; exists {
		t.Errorf("netns leaked from cached subscription")
	}
	if _, exists := api.Obj(inv.Nodes[0]["tls"])["certificate_path"]; exists {
		t.Errorf("tls.certificate_path leaked from cached subscription")
	}
	// Lightweight denylist sanitization preserves benign protocol/dial fields
	// (kTLS, multiplex, inline tls.ech, domain_resolver) while stripping
	// host/local-file escape fields.
	clean, ok := SanitizeSingboxOutbound(api.M{
		"type":                    "trojan",
		"tag":                     "ktls-node",
		"server":                  "a.example",
		"server_port":             443,
		"password":                "p",
		"multiplex":               api.M{"enabled": true, "protocol": "h2mux"},
		"tcp_fast_open":           true,
		"tcp_multi_path":          true,
		"connect_timeout":         "5s",
		"udp_fragment":            true,
		"domain_resolver":         "public",
		"default_domain_resolver": "public",
		"inet4_bind_address":      "192.0.2.1",
		"reuse_addr":              true,
		"override_port":           8080,
		"tls": api.M{
			"enabled":          true,
			"kernel_tx":        true,
			"kernel_rx":        false,
			"certificate_path": "/etc/passwd",
			"ech":              api.M{"enabled": true, "config_path": "/etc/hosts"},
		},
	})
	if !ok {
		t.Fatalf("expected SanitizeSingboxOutbound to accept benign protocol/dial fields")
	}
	if api.Obj(clean["multiplex"])["protocol"] != "h2mux" || clean["tcp_fast_open"] != true || clean["tcp_multi_path"] != true || clean["connect_timeout"] != "5s" || clean["udp_fragment"] != true || clean["domain_resolver"] != "public" || clean["default_domain_resolver"] != "public" {
		t.Fatalf("benign dial/protocol fields lost: %+v", clean)
	}
	for _, forbidden := range []string{"inet4_bind_address", "reuse_addr", "override_port"} {
		if _, exists := clean[forbidden]; exists {
			t.Fatalf("forbidden field %q leaked from SanitizeSingboxOutbound", forbidden)
		}
	}
	ktlsObj := api.Obj(clean["tls"])
	if ktlsObj["kernel_tx"] != true || ktlsObj["kernel_rx"] != false {
		t.Fatalf("kTLS booleans not preserved: %+v", ktlsObj)
	}
	if _, exists := ktlsObj["certificate_path"]; exists {
		t.Fatalf("certificate_path leaked from SanitizeSingboxOutbound")
	}
	if api.Obj(ktlsObj["ech"])["enabled"] != true {
		t.Fatalf("inline tls.ech lost from SanitizeSingboxOutbound: %+v", ktlsObj)
	}
	if _, exists := api.Obj(ktlsObj["ech"])["config_path"]; exists {
		t.Fatalf("tls.ech.config_path leaked from SanitizeSingboxOutbound")
	}
	// Intra-subscription detour to colliding tag must follow the renamed node.
	if got := api.S(inv.Nodes[7], "detour"); got != "香港 #2" {
		t.Errorf("relay-child detour = %q, want %q", got, "香港 #2")
	}
}

func TestCompatSurgeSanitizationAllProtocols(t *testing.T) {
	cases := []struct {
		name string
		node api.M
		want bool
	}{
		{"trojan-clean", api.M{"type": "trojan", "tag": "HK", "server": "a.example", "server_port": 443, "password": "demo"}, true},
		{"trojan-b64-pass-ws-ed", api.M{"type": "trojan", "tag": "HK", "server": "a.example", "server_port": 443, "password": "b64=secret==", "transport": api.M{"type": "ws", "path": "/?ed=2048", "headers": api.M{"Host": "ws.example.test"}}}, true},
		{"trojan-comma-pass", api.M{"type": "trojan", "tag": "HK", "server": "a.example", "server_port": 443, "password": "demo, tfo=true"}, false},
		{"trojan-equals-tag", api.M{"type": "trojan", "tag": "HK=bad", "server": "a.example", "server_port": 443, "password": "demo"}, false},
		{"trojan-equals-sni", api.M{"type": "trojan", "tag": "HK", "server": "a.example", "server_port": 443, "password": "demo", "tls": api.M{"enabled": true, "server_name": "a.example=bad"}}, false},
		{"trojan-newline-sni", api.M{"type": "trojan", "tag": "HK", "server": "a.example", "server_port": 443, "password": "demo", "tls": api.M{"enabled": true, "server_name": "a.example\n[Rule]"}}, false},
		{"trojan-section-tag", api.M{"type": "trojan", "tag": "[Rule]", "server": "a.example", "server_port": 443, "password": "demo"}, false},
		{"vmess-ws-ed", api.M{"type": "vmess", "tag": "VM", "server": "a.example", "server_port": 443, "uuid": "u", "transport": api.M{"type": "ws", "path": "/?ed=2048", "headers": api.M{"Host": "vm.example.test"}}}, true},
		{"vmess-ws-comma", api.M{"type": "vmess", "tag": "VM", "server": "a.example", "server_port": 443, "uuid": "u", "transport": api.M{"type": "ws", "path": "/ws,tfo=true"}}, false},
		{"vless-ws-ed", api.M{"type": "vless", "tag": "VL", "server": "a.example", "server_port": 443, "uuid": "u", "tls": api.M{"enabled": true, "server_name": "vl.example.test"}, "transport": api.M{"type": "ws", "path": "/?ed=2048", "headers": api.M{"Host": "vl.example.test"}}}, true},
		{"ss2022-128-b64", api.M{"type": "shadowsocks", "tag": "SS128", "server": "a.example", "server_port": 443, "method": "2022-blake3-aes-128-gcm", "password": "dGVzdGtleTE2Ynl0ZXM1Ng=="}, true},
		{"ss2022-256-b64", api.M{"type": "shadowsocks", "tag": "SS256", "server": "a.example", "server_port": 443, "method": "2022-blake3-aes-256-gcm", "password": "dGVzdGtleTMyYnl0ZXNmb3Jzc3Rlc3QxMjM0NTY3ODk="}, true},
		{"ss-equals-method", api.M{"type": "shadowsocks", "tag": "SS", "server": "a.example", "server_port": 443, "method": "aes-128-gcm=bad", "password": "demo"}, false},
		{"hy2-b64-pass", api.M{"type": "hysteria2", "tag": "HY", "server": "a.example", "server_port": 443, "password": "b64=hy2=="}, true},
		{"hy2-comma-sni", api.M{"type": "hysteria2", "tag": "HY", "server": "a.example", "server_port": 443, "password": "p", "tls": api.M{"enabled": true, "server_name": "a.example,skip-cert-verify=true"}}, false},
		{"anytls-b64-pass", api.M{"type": "anytls", "tag": "AT", "server": "a.example", "server_port": 443, "password": "b64=anytls="}, true},
		{"anytls-equals-server", api.M{"type": "anytls", "tag": "AT", "server": "a.example=bad", "server_port": 443, "password": "demo"}, false},
		{"snell-b64-psk-uri", api.M{"type": "snell", "tag": "SN", "server": "a.example", "server_port": 443, "version": 4, "psk": "c25lbGwtcHNrLWJhc2U2NA==", "obfs": "http", "obfs_host": "snell.example.test", "obfs_uri": "/?ed=2048"}, true},
		{"ss-stls-b64-passwords", api.M{"type": "shadowsocks", "tag": "STLS", "server": "a.example", "server_port": 443, "method": "2022-blake3-aes-128-gcm", "password": "dGVzdGtleTE2Ynl0ZXM1Ng==", "plugin": "shadow-tls", "plugin_opts": "host=cdn.example.test;password=stls=b64==;version=3"}, true},
		{"ss-stls-section-tag", api.M{"type": "shadowsocks", "tag": "[Rule]", "server": "a.example", "server_port": 443, "method": "aes-256-gcm", "password": "demo", "plugin": "shadow-tls", "plugin_opts": "host=cdn.example.test;password=stls-pass;version=3"}, false},
		{"ss-stls-equals-host", api.M{"type": "shadowsocks", "tag": "STLS", "server": "a.example", "server_port": 443, "method": "aes-256-gcm", "password": "demo", "plugin": "shadow-tls", "plugin_opts": "host=cdn.example.test=bad;password=stls-pass;version=3"}, false},
		{"ss-stls-comma-detour", api.M{"type": "shadowsocks", "tag": "STLS", "server": "a.example", "server_port": 443, "method": "aes-256-gcm", "password": "demo", "detour": "Relay,tfo=true", "plugin": "shadow-tls", "plugin_opts": "host=cdn.example.test;password=stls-pass;version=3"}, false},
		{"ss-stls-json-newline", api.M{"type": "shadowsocks", "tag": "STLS", "server": "a.example", "server_port": 443, "method": "aes-256-gcm", "password": "demo", "plugin": "shadow-tls", "plugin_opts": `{"host":"cdn.example.test\n[Rule]","password":"p","version":3}`}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Compat(tc.node)["surge"] == true; got != tc.want {
				t.Fatalf("Compat(%s)[surge] = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestSanitizeSingboxOutboundShadowTLSParity(t *testing.T) {
	cleanSTLS, ok := SanitizeSingboxOutbound(api.M{
		"type":            "shadowtls",
		"tag":             "carrier",
		"server":          "198.51.100.60",
		"server_port":     443,
		"version":         3,
		"password":        "stls=b64==",
		"domain_strategy": "ipv4_only",
		"connect_timeout": "5s",
		"tcp_fast_open":   true,
		"netns":           "/var/run/netns/host",
		"bind_interface":  "eth0",
		"routing_mark":    255,
		"tls": api.M{
			"enabled":          true,
			"server_name":      "cdn.example.test",
			"certificate_path": "/etc/passwd",
			"utls":             api.M{"enabled": true, "fingerprint": "chrome"},
		},
	})
	if !ok {
		t.Fatalf("expected valid shadowtls outbound accepted")
	}
	if cleanSTLS["version"] != 3 || cleanSTLS["password"] != "stls=b64==" || cleanSTLS["connect_timeout"] != "5s" || cleanSTLS["tcp_fast_open"] != true {
		t.Fatalf("shadowtls fields lost: %+v", cleanSTLS)
	}
	for _, forbidden := range []string{"netns", "bind_interface", "routing_mark"} {
		if _, exists := cleanSTLS[forbidden]; exists {
			t.Fatalf("forbidden field %q leaked in shadowtls outbound", forbidden)
		}
	}
	if _, exists := api.Obj(cleanSTLS["tls"])["certificate_path"]; exists {
		t.Fatalf("tls.certificate_path leaked in shadowtls outbound")
	}

	// Shadowsocks shadow-tls plugin normalized and accepted; unauthorized plugin & smuggled control chars rejected.
	cleanSS, ok := SanitizeSingboxOutbound(api.M{
		"type":        "shadowsocks",
		"tag":         "ss-stls",
		"server":      "198.51.100.61",
		"server_port": 443,
		"method":      "2022-blake3-aes-128-gcm",
		"password":    "dGVzdGtleTE2Ynl0ZXM1Ng==",
		"plugin":      "shadowtls",
		"plugin_opts": "host=cdn.example.test;password=stls=b64==;version=3",
	})
	if !ok || cleanSS["plugin"] != "shadow-tls" {
		t.Fatalf("expected shadowtls plugin normalized to shadow-tls, got ok=%v node=%+v", ok, cleanSS)
	}
	if _, ok := SanitizeSingboxOutbound(api.M{
		"type": "shadowsocks", "tag": "ss-bad", "server": "198.51.100.62", "server_port": 443,
		"method": "aes-256-gcm", "password": "p", "plugin": "/bin/sh", "plugin_opts": "-c id",
	}); ok {
		t.Fatalf("expected unauthorized shadowsocks plugin rejected")
	}
	if _, ok := SanitizeSingboxOutbound(api.M{
		"type": "shadowsocks", "tag": "ss-ctrl", "server": "198.51.100.63", "server_port": 443,
		"method": "aes-256-gcm", "password": "p", "plugin": "shadow-tls",
		"plugin_opts": `{"host":"cdn.example.test\n[Rule]","password":"p","version":3}`,
	}); ok {
		t.Fatalf("expected control-char smuggled shadow-tls plugin_opts rejected")
	}
}
