package compiler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
)

func newCommentTestEnv(t *testing.T) (*http.ServeMux, *api.State) {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		Runtime:    config.Runtime{DNSProvider: "auto"},
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	mux := http.NewServeMux()
	idx := rulesets.Register(mux, state, nil)
	Register(mux, state, idx, nil)
	return mux, state
}

func doPolicyJSON(t *testing.T, mux *http.ServeMux, method, path string, body any) (int, api.M) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var out api.M
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response (%d): %v\nbody=%s", rec.Code, err, rec.Body.String())
		}
	}
	return rec.Code, out
}

func TestVisualPutPolicyPreservesCommentsAndUTF8Emoji(t *testing.T) {
	mux, state := newCommentTestEnv(t)

	initialYAML := strings.Join([]string{
		`# 文件头部总注释`,
		`# 维护说明：手写规则注释必须保留`,
		``,
		`version: 1 # 协议版本`,
		`# 全局设置区`,
		`settings:`,
		`  ruleset_download_detour: '🚀 默认代理' # 规则集下载出口`,
		`# 地区组配置`,
		`regions:`,
		`  list:`,
		`    # 香港主力节点`,
		`    - name: '🇭🇰 香港节点'`,
		`      filter: '(?i)^(?=.*(?:🇭🇰|香港|Hong\s*Kong)).*$' # 香港正则`,
		`    # 日本备用节点`,
		`    - name: '🇯🇵 日本节点'`,
		`      filter: '(?i)JP|Japan'`,
		`# 场景分组配置`,
		`scenes:`,
		`  # 默认代理场景`,
		`  - name: '🚀 默认代理'`,
		`    options:`,
		`      - '🇭🇰 香港节点' # 首选香港`,
		`      - '🇯🇵 日本节点'`,
		`  - name: '🧠 AI 工具'`,
		`    options:`,
		`      - '🇯🇵 日本节点'`,
		`# 路由规则区`,
		`routes:`,
		`  # 自定义 AI 域名组（按 tag 匹配）`,
		`  - tag: user-ai`,
		`    domain_suffix:`,
		`      - ai.example.com # 保留域名行尾注释`,
		`      - old.example.test # 即将删除的域名`,
		`    to: '🧠 AI 工具' # AI 出口备注`,
		`  # 即将删除的旧规则注释（严禁串到相邻规则）`,
		`  - tag: obsolete-rule`,
		`    domain_suffix:`,
		`      - remove.example.test`,
		`    to: DIRECT`,
		`    obsolete_extra: legacy-value`,
		`  # Google 无 tag 规则上方注释`,
		`  - geosite: google # Google 分类行尾注释`,
		`    to: '🚀 默认代理'`,
		`  # 国内直连无 tag 规则上方注释`,
		`  - geosite: cn`,
		`    to: DIRECT`,
		`# 兜底出口区`,
		`final: '🚀 默认代理'`,
		`# 文件末尾注释`,
		``,
	}, "\n")

	if err := state.WritePolicy([]byte(initialYAML)); err != nil {
		t.Fatal(err)
	}

	// Simulate visual save:
	// - reorder routes (move cn before google, keep user-ai first, add a new rule, delete obsolete-rule)
	// - edit user-ai domain list (remove old.example.test, add chat.example.org)
	// - edit untagged google rule target from 默认代理 to 🇯🇵 日本节点
	// - verify no stale fields remain and no comments leak across rules
	code, getRes := doPolicyJSON(t, mux, http.MethodGet, "/api/policy", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/policy failed: %d %v", code, getRes)
	}
	policy := api.Obj(getRes["policy"])
	policy["routes"] = []any{
		api.M{
			"tag":           "user-ai",
			"domain_suffix": []any{"ai.example.com", "chat.example.org"},
			"to":            "🧠 AI 工具",
		},
		api.M{
			"geosite": "cn",
			"to":      "DIRECT",
		},
		api.M{
			"tag":           "brand-new",
			"domain_suffix": []any{"new.example.net"},
			"to":            "🇭🇰 香港节点",
		},
		api.M{
			"geosite": "google",
			"to":      "🇯🇵 日本节点",
			"why":     "改走日本",
		},
	}

	code, putRes := doPolicyJSON(t, mux, http.MethodPut, "/api/policy", api.M{"policy": policy})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/policy failed: %d %v", code, putRes)
	}

	gotYAML := api.S(putRes, "raw_yaml")
	if strings.Contains(gotYAML, `\U000`) {
		t.Fatalf("saved YAML must not contain \\U000 escapes:\n%s", gotYAML)
	}

	// Verify preserved document, section, key, scalar, tagged, and untagged rule comments.
	for _, want := range []string{
		"# 文件头部总注释",
		"# 维护说明：手写规则注释必须保留",
		"version: 1 # 协议版本",
		"# 全局设置区",
		"ruleset_download_detour: '🚀 默认代理' # 规则集下载出口",
		"# 地区组配置",
		"# 香港主力节点",
		"# 香港正则",
		"# 日本备用节点",
		"# 场景分组配置",
		"# 默认代理场景",
		"- '🇭🇰 香港节点' # 首选香港",
		"# 路由规则区",
		"# 自定义 AI 域名组（按 tag 匹配）",
		"- ai.example.com # 保留域名行尾注释",
		"# AI 出口备注",
		"# Google 无 tag 规则上方注释",
		"geosite: google # Google 分类行尾注释",
		"# 国内直连无 tag 规则上方注释",
		"# 兜底出口区",
		"# 文件末尾注释",
	} {
		if !strings.Contains(gotYAML, want) {
			t.Fatalf("expected comment/content %q to be preserved\n--- got ---\n%s", want, gotYAML)
		}
	}

	// Deleted rule & field comments must NOT survive or cross-contaminate neighbors.
	for _, forbidden := range []string{
		"obsolete-rule",
		"obsolete_extra",
		"即将删除的旧规则注释",
		"old.example.test",
		"即将删除的域名",
	} {
		if strings.Contains(gotYAML, forbidden) {
			t.Fatalf("deleted artifact %q leaked into saved YAML:\n%s", forbidden, gotYAML)
		}
	}

	// Verify comment ordering follows reordered rules (cn comment appears before google comment).
	cnCommentPos := strings.Index(gotYAML, "# 国内直连无 tag 规则上方注释")
	cnRulePos := strings.Index(gotYAML, "geosite: cn")
	googleCommentPos := strings.Index(gotYAML, "# Google 无 tag 规则上方注释")
	googleRulePos := strings.Index(gotYAML, "geosite: google")
	if !(cnCommentPos < cnRulePos && cnRulePos < googleCommentPos && googleCommentPos < googleRulePos) {
		t.Fatalf("rule comments did not move cleanly with reordered rules:\n%s", gotYAML)
	}

	// Verify saved YAML is semantically identical to submitted policy.
	var decoded api.M
	if err := yaml.Unmarshal([]byte(gotYAML), &decoded); err != nil {
		t.Fatalf("unmarshal saved YAML: %v", err)
	}
	routes := api.Arr(decoded["routes"])
	if len(routes) != 4 || api.S(api.Obj(routes[3]), "to") != "🇯🇵 日本节点" || api.S(api.Obj(routes[3]), "why") != "改走日本" {
		t.Fatalf("unexpected decoded routes: %#v", routes)
	}
}

func TestQuickAddPreservesCommentsAndUTF8Emoji(t *testing.T) {
	mux, state := newCommentTestEnv(t)

	initialYAML := strings.Join([]string{
		`# Quick-Add 头部注释`,
		`version: 1`,
		`settings:`,
		`  ruleset_download_detour: '🚀 默认代理'`,
		`scenes:`,
		`  - name: '🚀 默认代理'`,
		`    options:`,
		`      - DIRECT`,
		`routes:`,
		`  # 已有自定义组注释`,
		`  - tag: user-dev`,
		`    domain_suffix:`,
		`      - dev.example.com # 保留原域名注释`,
		`    to: '🚀 默认代理'`,
		`  # 兜底国内注释`,
		`  - geosite: cn`,
		`    to: DIRECT`,
		`final: '🚀 默认代理'`,
		``,
	}, "\n")

	if err := state.WritePolicy([]byte(initialYAML)); err != nil {
		t.Fatal(err)
	}

	// 1. merge_group quick-add
	code, res := doPolicyJSON(t, mux, http.MethodPost, "/api/policy/quick-add", api.M{
		"mode":       "merge_group",
		"group_tag":  "user-dev",
		"match_type": "domain_suffix",
		"domain":     "docs.example.org",
	})
	if code != http.StatusOK {
		t.Fatalf("quick-add merge_group failed: %d %v", code, res)
	}
	got := api.S(res, "raw_yaml")
	for _, want := range []string{
		"# Quick-Add 头部注释",
		"# 已有自定义组注释",
		"- dev.example.com # 保留原域名注释",
		"- docs.example.org",
		"# 兜底国内注释",
		"to: '🚀 默认代理'",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("merge_group lost %q\n--- got ---\n%s", want, got)
		}
	}
	if strings.Contains(got, `\U000`) {
		t.Fatalf("quick-add produced \\U000 escapes:\n%s", got)
	}

	// 2. new_inline quick-add
	code, res = doPolicyJSON(t, mux, http.MethodPost, "/api/policy/quick-add", api.M{
		"mode":       "new_inline",
		"tag":        "user-media",
		"match_type": "domain_suffix",
		"domain":     "media.example.net",
		"to":         "🚀 默认代理",
	})
	if code != http.StatusOK {
		t.Fatalf("quick-add new_inline failed: %d %v", code, res)
	}
	got = api.S(res, "raw_yaml")
	for _, want := range []string{
		"# Quick-Add 头部注释",
		"# 已有自定义组注释",
		"- dev.example.com # 保留原域名注释",
		"tag: user-media",
		"- media.example.net",
		"# 兜底国内注释",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("new_inline lost %q\n--- got ---\n%s", want, got)
		}
	}
}

func TestMarshalPolicyPreservingCommentsFallbackOnCorruptExisting(t *testing.T) {
	next := api.M{
		"version": 1,
		"routes":  []any{api.M{"geosite": "cn", "to": "DIRECT"}},
		"final":   "🚀 默认代理",
	}
	for name, existing := range map[string][]byte{
		"empty":     nil,
		"corrupt":   []byte("version: [\n:::invalid"),
		"multi_doc": []byte("version: 1\n---\nversion: 2\n"),
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := marshalPolicyPreservingComments(existing, next)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var decoded api.M
			if err := yaml.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("fallback output invalid YAML: %v", err)
			}
			if api.S(decoded, "final") != "🚀 默认代理" {
				t.Fatalf("unexpected decoded map: %#v", decoded)
			}
		})
	}
}

func TestResetDraftPreservesLegacyLiveWithoutFalseDirty(t *testing.T) {
	mux, state := newCommentTestEnv(t)

	legacyLive := "version: 1\nsettings:\n  ruleset_download_detour: \"\\U0001F680 默认代理\"\nfinal: \"\\U0001F680 默认代理\"\n"
	livePath := filepath.Join(state.DataDir, "live", "policy.yaml")
	if err := os.WriteFile(livePath, []byte(legacyLive), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := state.WritePolicy([]byte("version: 1\nfinal: DIRECT\n")); err != nil {
		t.Fatal(err)
	}

	code, res := doPolicyJSON(t, mux, http.MethodPost, "/api/policy/reset-draft", api.M{})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/reset-draft failed: %d %v", code, res)
	}
	if res["dirty"] != false {
		t.Fatalf("expected dirty=false immediately after reset-draft on legacy live, got %v", res["dirty"])
	}
	gotRaw, _ := res["raw_yaml"].(string)
	if gotRaw != legacyLive {
		t.Fatalf("expected reset draft to match legacy live verbatim:\ngot:  %q\nwant: %q", gotRaw, legacyLive)
	}
	code, getRes := doPolicyJSON(t, mux, http.MethodGet, "/api/policy", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/policy failed: %d %v", code, getRes)
	}
	if getRes["dirty"] != false {
		t.Fatalf("expected GET /api/policy dirty=false after reset-draft on legacy live, got %v", getRes["dirty"])
	}
	if gotGetRaw, _ := getRes["raw_yaml"].(string); gotGetRaw != legacyLive {
		t.Fatalf("expected GET /api/policy raw_yaml to match legacy live verbatim:\ngot:  %q\nwant: %q", gotGetRaw, legacyLive)
	}
}
