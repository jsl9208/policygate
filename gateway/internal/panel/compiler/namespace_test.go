package compiler

import (
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/store"
)

func TestCompilerNamespaceIsolationAndTagUniqueness(t *testing.T) {
	basePolicy := func() api.M {
		return api.M{
			"regions": api.M{"list": []any{api.M{"name": "香港", "filter": "^HK"}}},
			"scenes":  []any{api.M{"name": "🚀 默认代理", "options": []any{"香港", "DIRECT"}}},
			"routes":  []any{},
			"final":   "🚀 默认代理",
		}
	}

	// 1. Policy groups must reject all system reserved names including GLOBAL, BLOCK, 🍃 延迟辅助, COMPATIBLE, DIRECT.
	for _, reserved := range []string{"GLOBAL", "DIRECT", "BLOCK", "REJECT", "🍃 延迟辅助", "COMPATIBLE", "🎯 全球直连", "🐸 手动选择", "♻️ 自动选择"} {
		p := basePolicy()
		p["scenes"] = append(p["scenes"].([]any), api.M{"name": reserved, "options": []any{"DIRECT"}})
		res := Compile(p)
		if res.OK {
			t.Errorf("expected reserved group name %q to be rejected", reserved)
		}
	}

	// 2. Duplicate enabled outbound tags must be rejected by compiler.
	dupNodes := []api.M{
		{"tag": "HK-1", "type": "trojan", "server": "198.51.100.1", "server_port": 443, "password": "demo"},
		{"tag": "HK-1", "type": "trojan", "server": "198.51.100.2", "server_port": 443, "password": "demo"},
	}
	if res := ForPublish(basePolicy(), dupNodes); res.OK || !strings.Contains(strings.Join(res.Errors, " "), "重复") {
		t.Fatalf("expected duplicate node tags to fail compile, got OK=%v errors=%v", res.OK, res.Errors)
	}

	// 3. External subscription and manual nodes colliding with reserved system names
	// compile with warnings (render isolates them with deterministic suffixes so built-in
	// exits retain priority); external subscription nodes colliding with policy groups
	// also warn instead of blocking policy edits, while manual nodes colliding with
	// policy groups remain rejected.
	for _, reserved := range []string{"GLOBAL", "BLOCK", "🍃 延迟辅助", "COMPATIBLE", "DIRECT"} {
		inv := nodeparser.Inventory{
			Nodes:      []api.M{{"tag": reserved, "type": "trojan", "server": "198.51.100.1", "server_port": 443, "password": "demo"}},
			Subscribed: map[string]bool{reserved: true},
		}
		res := ForPublishInventory(basePolicy(), inv)
		if !res.OK || len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "自动隔离") {
			t.Errorf("expected external subscription node named %q to compile with isolation warning, got OK=%v warnings=%v errors=%v", reserved, res.OK, res.Warnings, res.Errors)
		}
		manualRes := ForPublish(basePolicy(), []api.M{
			{"tag": reserved, "type": "trojan", "server": "198.51.100.1", "server_port": 443, "password": "demo"},
		})
		if !manualRes.OK || len(manualRes.Warnings) == 0 {
			t.Errorf("expected manual node named %q to compile with warning, got OK=%v warnings=%v errors=%v", reserved, manualRes.OK, manualRes.Warnings, manualRes.Errors)
		}
	}
	subGroupInv := nodeparser.Inventory{
		Nodes:      []api.M{{"tag": "香港", "type": "trojan", "server": "198.51.100.1", "server_port": 443, "password": "demo"}},
		Subscribed: map[string]bool{"香港": true},
	}
	if res := ForPublishInventory(basePolicy(), subGroupInv); !res.OK || len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "自动隔离") {
		t.Fatalf("expected external subscription node colliding with policy group to compile with warning, got OK=%v warnings=%v errors=%v", res.OK, res.Warnings, res.Errors)
	}
	if res := ForPublish(basePolicy(), []api.M{{"tag": "香港", "type": "trojan", "server": "198.51.100.1", "server_port": 443, "password": "demo"}}); res.OK {
		t.Fatalf("expected manual node colliding with policy group to remain rejected")
	}

	// 4. End-to-end: external subscription with colliding names is renamed by nodeparser.SnapshotWithSources
	// and compiles cleanly without blocking publish or sing-box startup.
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &api.State{PolicyStore: st}
	if err := store.AtomicWrite(filepath.Join(st.DataDir, "policy.yaml"), []byte(`regions:
  list:
    - name: 香港
      filter: "^香港"
scenes:
  - name: "🚀 默认代理"
    options: ["香港", "DIRECT"]
routes: []
final: "🚀 默认代理"
`)); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(filepath.Join(st.SecretsDir, "nodes.json"), []byte(`{"nodes":[]}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(filepath.Join(st.SecretsDir, "subscriptions.json"), []byte(`{"subscriptions":[{"id":"feed","name":"Feed"}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(filepath.Join(st.SecretsDir, nodeparser.Cache("feed")), []byte(`[
		{"type":"trojan","tag":"GLOBAL","server":"198.51.100.1","server_port":443,"password":"demo"},
		{"type":"trojan","tag":"🍃 延迟辅助","server":"198.51.100.2","server_port":443,"password":"demo"},
		{"type":"trojan","tag":"COMPATIBLE","server":"198.51.100.3","server_port":443,"password":"demo"},
		{"type":"trojan","tag":"香港","server":"198.51.100.4","server_port":443,"password":"demo"},
		{"type":"trojan","tag":"🚀 默认代理","server":"198.51.100.5","server_port":443,"password":"demo"}
	]`)); err != nil {
		t.Fatal(err)
	}
	p, _, err := s.Policy()
	if err != nil {
		t.Fatal(err)
	}
	inv, err := nodeparser.SnapshotWithSources(s)
	if err != nil {
		t.Fatal(err)
	}
	res := compile(p, &inv)
	if !res.OK {
		t.Fatalf("expected merged subscription with colliding names to compile cleanly, errors=%v", res.Errors)
	}
}
