package compiler

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
)

func compileYAML(t *testing.T, yml string) Result {
	t.Helper()
	var p api.M
	if err := yaml.Unmarshal([]byte(yml), &p); err != nil {
		t.Fatalf("unmarshal yaml: %v", err)
	}
	return Compile(p)
}

func TestEvaluateCNFallbackSelfFallbackAndOmissionGuards(t *testing.T) {
	const header = "regions: {list: []}\nscenes: []\nroutes: []\nfinal: DIRECT\n"

	// 1. Explicit fallback_server == server must fail.
	res := compileYAML(t, header+`
dns:
  servers:
    local: {type: udp, server: 192.0.2.53}
    public: {type: https, server: 1.1.1.1}
  final: public
  evaluate_cn_fallback:
    enabled: true
    server: local
    fallback_server: local
`)
	if res.OK {
		t.Fatalf("expected compile error for explicit fallback_server == server")
	}

	// 2. Omitted fallback_server with explicit dns.final == server must fail.
	res = compileYAML(t, header+`
dns:
  servers:
    local: {type: udp, server: 192.0.2.53}
    public: {type: https, server: 1.1.1.1}
  final: local
  evaluate_cn_fallback:
    enabled: true
    server: local
`)
	if res.OK {
		t.Fatalf("expected compile error when omitted fallback_server falls back to dns.final == server")
	}

	// 3. Omitted fallback_server and omitted dns.final where derived final == server
	// (foreign uses detour so local is the sole direct bootstrap) must fail.
	res = compileYAML(t, header+`
dns:
  servers:
    local: {type: udp, server: 192.0.2.53}
    foreign: {type: tls, server: 8.8.8.8, detour: "🐸 手动选择"}
  evaluate_cn_fallback:
    enabled: true
    server: local
`)
	if res.OK {
		t.Fatalf("expected compile error when derived dns.final == server")
	}

	// 4. Omitted fallback_server and omitted dns.final where derived final ("public") != server ("local")
	// succeeds with an explicit warning.
	res = compileYAML(t, header+`
dns:
  servers:
    local: {type: udp, server: 192.0.2.53}
    public: {type: https, server: 1.1.1.1}
  evaluate_cn_fallback:
    enabled: true
    server: local
`)
	if !res.OK {
		t.Fatalf("expected compile OK with warning when derived final differs, got errors: %v", res.Errors)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "fallback_server 与 dns.final 同时省略") {
		t.Fatalf("expected double-omission warning, got warnings: %v", res.Warnings)
	}

	// 5. Explicit distinct fallback_server succeeds cleanly without double-omission warning.
	res = compileYAML(t, header+`
dns:
  servers:
    local: {type: udp, server: 192.0.2.53}
    foreign: {type: tls, server: 8.8.8.8, detour: "🐸 手动选择"}
  evaluate_cn_fallback:
    enabled: true
    server: local
    fallback_server: foreign
`)
	if !res.OK {
		t.Fatalf("expected compile OK for distinct explicit fallback_server, got errors: %v", res.Errors)
	}
	if strings.Contains(strings.Join(res.Warnings, "\n"), "同时省略") {
		t.Fatalf("unexpected double-omission warning when fallback_server is set: %v", res.Warnings)
	}
}

func TestMatchResponseValidationAndLogicalRecursion(t *testing.T) {
	const header = `
regions: {list: []}
scenes: []
routes: []
final: DIRECT
dns:
  servers:
    local: {type: udp, server: 192.0.2.53}
    public: {type: https, server: 1.1.1.1}
  final: public
`

	// 1. Valid preceding evaluate tag + string match_response (including nested logical ip_cidr/geoip)
	// passes both with evaluate_cn_fallback enabled and disabled.
	for _, evalEnabled := range []string{"true", "false"} {
		res := compileYAML(t, header+`
  evaluate_cn_fallback: {enabled: `+evalEnabled+`, server: local}
  rules:
    - action: evaluate
      server: local
      tag: my_eval
    - type: logical
      mode: and
      match_response: my_eval
      rules:
        - ip_cidr: ["192.0.2.0/24"]
        - type: logical
          mode: or
          rules:
            - geoip: ["cn"]
            - ip_is_private: true
      action: respond
`)
		if !res.OK {
			t.Fatalf("evalEnabled=%s expected valid logical match_response to pass, got errors: %v", evalEnabled, res.Errors)
		}
	}

	// 2. Non-string / empty / whitespace / null match_response rejected even when evaluate_cn_fallback is off.
	for _, evalEnabled := range []string{"true", "false"} {
		for _, badVal := range []string{"true", "false", "123", `""`, `"   "`, "null"} {
			res := compileYAML(t, header+`
  evaluate_cn_fallback: {enabled: `+evalEnabled+`, server: local}
  rules:
    - action: evaluate
      server: local
      tag: my_eval
    - match_response: `+badVal+`
      ip_cidr: ["192.0.2.0/24"]
      action: respond
`)
			if res.OK {
				t.Errorf("evalEnabled=%s accepted invalid match_response=%s", evalEnabled, badVal)
			}
		}
	}

	// 3. Undeclared tag or forward-referenced evaluate tag rejected regardless of evaluate_cn_fallback.
	for _, evalEnabled := range []string{"true", "false"} {
		res := compileYAML(t, header+`
  evaluate_cn_fallback: {enabled: `+evalEnabled+`, server: local}
  rules:
    - match_response: missing_tag
      action: respond
    - action: evaluate
      server: local
      tag: missing_tag
`)
		if res.OK {
			t.Errorf("evalEnabled=%s accepted forward/undeclared match_response tag", evalEnabled)
		}
	}

	// 4. Nested strategy inside logical match_response still conflicts when evaluate_cn_fallback is enabled.
	res := compileYAML(t, header+`
  evaluate_cn_fallback: {enabled: true, server: local}
  rules:
    - action: evaluate
      server: local
      tag: my_eval
    - type: logical
      mode: and
      match_response: my_eval
      rules:
        - strategy: ipv4_only
      action: respond
`)
	if res.OK {
		t.Fatalf("expected nested strategy conflict with evaluate_cn_fallback")
	}

	// 5. Nested ip_cidr without outer match_response still conflicts when evaluate_cn_fallback is enabled.
	res = compileYAML(t, header+`
  evaluate_cn_fallback: {enabled: true, server: local}
  rules:
    - type: logical
      mode: and
      rules:
        - ip_cidr: ["192.0.2.0/24"]
      server: public
`)
	if res.OK {
		t.Fatalf("expected nested ip_cidr without match_response to conflict with evaluate_cn_fallback")
	}
}

func TestLegacySpeculativeFieldWarnsWithoutBreakingCompile(t *testing.T) {
	res := compileYAML(t, `
regions: {list: []}
scenes: []
routes: []
final: DIRECT
dns:
  servers:
    local: {type: udp, server: 192.0.2.53}
    public: {type: https, server: 1.1.1.1}
  final: public
  evaluate_cn_fallback:
    enabled: true
    server: local
    speculative: true
  rules:
    - domain: ["example.test"]
      server: public
      speculative: false
`)
	if !res.OK {
		t.Fatalf("expected legacy speculative YAML to compile cleanly, got errors: %v", res.Errors)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "dns.evaluate_cn_fallback.speculative 已弃用") {
		t.Fatalf("missing evaluate_cn_fallback.speculative deprecation warning: %v", res.Warnings)
	}
	if !strings.Contains(joined, "dns.rules[].speculative 已弃用") {
		t.Fatalf("missing dns.rules[].speculative deprecation warning: %v", res.Warnings)
	}
}
