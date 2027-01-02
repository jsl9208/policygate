package subscriptions

import (
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestSingboxJSONSanitization(t *testing.T) {
	raw := `{
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"},
			{"type": "dns", "tag": "dns-out"},
			{"type": "selector", "tag": "sel", "outbounds": ["hk-safe"]},
			{"type": "urltest", "tag": "auto", "outbounds": ["hk-safe"]},
			{
				"type": "trojan",
				"tag": "hk-safe",
				"server": "edge.example.test",
				"server_port": 443,
				"password": "demo-password",
				"multiplex": {"enabled": true, "protocol": "h2mux"},
				"tcp_fast_open": true,
				"domain_resolver": "public",
				"netns": "/var/run/netns/host",
				"bind_interface": "eth0",
				"routing_mark": 255,
				"protect_path": "/run/protect.sock",
				"override_address": "192.0.2.99",
				"override_port": 80,
				"tls": {
					"enabled": true,
					"server_name": "edge.example.test",
					"alpn": ["h2", "http/1.1"],
					"certificate_path": "/etc/passwd",
					"key_path": "/etc/shadow",
					"certificate": "-----BEGIN CERTIFICATE-----",
					"key": "-----BEGIN PRIVATE KEY-----",
					"ech": {"enabled": true, "config_path": "/etc/hosts"},
					"acme": {"data_directory": "/tmp/acme"},
					"utls": {"enabled": true, "fingerprint": "chrome"}
				},
				"transport": {
					"type": "ws",
					"path": "/ws",
					"headers": {"Host": "ws.example.test"}
				}
			},
			{
				"type": "vless",
				"tag": "jp-reality",
				"server": "198.51.100.10",
				"server_port": 443,
				"uuid": "00000000-0000-4000-8000-000000000001",
				"flow": "xtls-rprx-vision",
				"tls": {
					"enabled": true,
					"server_name": "sni.example.test",
					"reality": {"enabled": true, "public_key": "pub-demo", "short_id": "01ab"},
					"utls": {"enabled": true, "fingerprint": "chrome"}
				}
			},
			{
				"type": "shadowsocks",
				"tag": "ss-ok",
				"server": "ss.example.test",
				"server_port": 8388,
				"method": "aes-256-gcm",
				"password": "demo",
				"plugin": "simple-obfs",
				"plugin_opts": "obfs=http;obfs-host=host.example.test"
			},
			{
				"type": "shadowsocks",
				"tag": "ss-evil-plugin",
				"server": "ss.example.test",
				"server_port": 8388,
				"method": "aes-256-gcm",
				"password": "demo",
				"plugin": "/bin/sh",
				"plugin_opts": "-c id"
			},
			{
				"type": "trojan",
				"tag": "bad-port-high",
				"server": "a.example",
				"server_port": 70000,
				"password": "demo"
			},
			{
				"type": "trojan",
				"tag": "bad-port-zero",
				"server": "a.example",
				"server_port": 0,
				"password": "demo"
			},
			{
				"type": "trojan",
				"tag": "ctrl\ninjected",
				"server": "a.example",
				"server_port": 443,
				"password": "demo"
			},
			{
				"type": "trojan",
				"tag": "ctrl-header",
				"server": "a.example",
				"server_port": 443,
				"password": "demo",
				"transport": {
					"type": "ws",
					"path": "/ws",
					"headers": {"Host\r\nX-Evil": "bad.example"}
				}
			},
			{
				"type": "wireguard",
				"tag": "wg-unsupported",
				"server": "a.example",
				"server_port": 51820
			}
		]
	}`

	nodes, stats, err := parse(raw, nil)
	if err != nil {
		t.Fatalf("parse singbox_json failed: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 safe nodes, got %d: %+v", len(nodes), nodes)
	}
	// 6 malicious/unsupported nodes rejected; 5 builtin types silently skipped without counting as unsupported.
	if stats["skipped_unsupported_count"] != 6 {
		t.Fatalf("expected skipped_unsupported_count=6, got %v", stats["skipped_unsupported_count"])
	}

	trojan := nodes[0]
	if trojan["tag"] != "hk-safe" || trojan["server"] != "edge.example.test" || trojan["server_port"] != 443 || trojan["password"] != "demo-password" {
		t.Fatalf("legitimate trojan fields lost: %+v", trojan)
	}
	if api.Obj(trojan["multiplex"])["protocol"] != "h2mux" || trojan["tcp_fast_open"] != true || trojan["domain_resolver"] != "public" {
		t.Fatalf("benign dial/multiplex fields lost: %+v", trojan)
	}
	for _, forbidden := range []string{"netns", "bind_interface", "routing_mark", "protect_path", "override_address", "override_port"} {
		if _, exists := trojan[forbidden]; exists {
			t.Errorf("forbidden top-level field %q leaked through sanitization", forbidden)
		}
	}
	tls := api.Obj(trojan["tls"])
	if tls["enabled"] != true || tls["server_name"] != "edge.example.test" || api.Obj(tls["utls"])["fingerprint"] != "chrome" {
		t.Fatalf("legitimate tls fields lost: %+v", tls)
	}
	for _, forbidden := range []string{"certificate_path", "key_path", "certificate", "key", "acme"} {
		if _, exists := tls[forbidden]; exists {
			t.Errorf("forbidden tls field %q leaked through sanitization", forbidden)
		}
	}
	ech := api.Obj(tls["ech"])
	if ech["enabled"] != true {
		t.Fatalf("inline tls.ech lost through sanitization: %+v", tls)
	}
	if _, exists := ech["config_path"]; exists {
		t.Errorf("forbidden tls.ech.config_path leaked through sanitization")
	}
	tr := api.Obj(trojan["transport"])
	if tr["type"] != "ws" || tr["path"] != "/ws" || api.Obj(tr["headers"])["Host"] != "ws.example.test" {
		t.Fatalf("legitimate transport fields lost: %+v", tr)
	}

	vless := nodes[1]
	if vless["flow"] != "xtls-rprx-vision" || api.Obj(api.Obj(vless["tls"])["reality"])["public_key"] != "pub-demo" {
		t.Fatalf("legitimate vless reality fields lost: %+v", vless)
	}

	ss := nodes[2]
	if ss["plugin"] != "obfs-local" || ss["plugin_opts"] != "obfs=http;obfs-host=host.example.test" {
		t.Fatalf("legitimate shadowsocks plugin fields lost: %+v", ss)
	}
}

func TestSingboxJSONCaseInsensitiveSanitization(t *testing.T) {
	raw := `{
		"outbounds": [
			{
				"type": "trojan",
				"tag": "hk-case-clean",
				"server": "edge.example.test",
				"server_port": 443,
				"password": "demo",
				"Bind_Interface": "eth0",
				"NetNS": "/var/run/netns/host",
				"Protect_Path": "/run/protect.sock",
				"Override_Address": "192.0.2.99",
				"Override_Port": 80,
				"Routing_Mark": 255,
				"TLS": {
					"enabled": true,
					"server_name": "edge.example.test",
					"Certificate_Path": "/etc/passwd",
					"Key_Path": "/etc/shadow",
					"ECH": {"enabled": true, "Config_Path": "/etc/hosts"}
				},
				"Transport": {
					"type": "ws",
					"path": "/ws",
					"Headers": {"Host": "ws.example.test"}
				}
			},
			{
				"type": "shadowsocks",
				"tag": "ss-upper-plugin",
				"server": "ss.example.test",
				"server_port": 8388,
				"method": "aes-256-gcm",
				"password": "demo",
				"Plugin": "/bin/sh",
				"Plugin_Opts": "-c id"
			},
			{
				"type": "shadowsocks",
				"tag": "ss-dup-plugin",
				"server": "ss.example.test",
				"server_port": 8388,
				"method": "aes-256-gcm",
				"password": "demo",
				"plugin": "",
				"Plugin": "/bin/sh"
			},
			{
				"type": "trojan",
				"tag": "bad-mixed-headers",
				"server": "a.example",
				"server_port": 443,
				"password": "demo",
				"Transport": {
					"type": "ws",
					"path": "/ws",
					"Headers": {"Host\r\nX-Evil": "bad.example"}
				}
			}
		]
	}`

	nodes, stats, err := parse(raw, nil)
	if err != nil {
		t.Fatalf("parse singbox_json failed: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 safe node after case-insensitive sanitization, got %d: %+v", len(nodes), nodes)
	}
	if stats["skipped_unsupported_count"] != 3 {
		t.Fatalf("expected skipped_unsupported_count=3, got %v", stats["skipped_unsupported_count"])
	}
	n := nodes[0]
	if n["tag"] != "hk-case-clean" {
		t.Fatalf("unexpected surviving node: %+v", n)
	}
	for _, forbidden := range []string{"Bind_Interface", "bind_interface", "NetNS", "netns", "Protect_Path", "protect_path", "Override_Address", "override_address", "Override_Port", "override_port", "Routing_Mark", "routing_mark"} {
		if _, exists := n[forbidden]; exists {
			t.Errorf("forbidden mixed-case field %q leaked: %+v", forbidden, n)
		}
	}
	tls := api.Obj(n["tls"])
	if tls["enabled"] != true || tls["server_name"] != "edge.example.test" {
		t.Fatalf("expected canonical tls fields preserved: %+v", n)
	}
	for _, forbidden := range []string{"Certificate_Path", "certificate_path", "Key_Path", "key_path"} {
		if _, exists := tls[forbidden]; exists {
			t.Errorf("forbidden mixed-case tls field %q leaked: %+v", forbidden, tls)
		}
	}
	ech := api.Obj(tls["ech"])
	if ech["enabled"] != true {
		t.Fatalf("expected canonical tls.ech preserved: %+v", tls)
	}
	if _, exists := ech["Config_Path"]; exists {
		t.Errorf("forbidden mixed-case tls.ech.Config_Path leaked: %+v", ech)
	}
	tr := api.Obj(n["transport"])
	if api.Obj(tr["headers"])["Host"] != "ws.example.test" {
		t.Fatalf("expected canonical transport.headers preserved: %+v", tr)
	}
}
