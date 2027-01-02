package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ReservedOutboundTags returns the canonical set of system outbound tags that
// external subscriptions and policy groups must never shadow.
func ReservedOutboundTags() map[string]bool {
	return map[string]bool{
		"GLOBAL":         true,
		"DIRECT":         true,
		"BLOCK":          true,
		"REJECT":         true,
		"REJECT-DROP":    true,
		"REJECT-TINYGIF": true,
		"REJECT-NO-DROP": true,
		"PASS":           true,
		"COMPATIBLE":     true,
		direct:           true,
		manual:           true,
		auto:             true,
		helper:           true,
		"🚫 拦截":           true,
	}
}

func reservedSystemTags() set {
	return set(ReservedOutboundTags())
}

// HasControlChar reports whether s contains ASCII control characters or Unicode
// line separators that can corrupt YAML/INI/header serialization.
func HasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x0085 || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

// HasAnyControlChar recursively checks strings, slices, maps, and ordered
// objects for control characters in keys or string values.
func HasAnyControlChar(v any) bool {
	switch x := v.(type) {
	case string:
		return HasControlChar(x)
	case []string:
		for _, s := range x {
			if HasControlChar(s) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if HasAnyControlChar(item) {
				return true
			}
		}
	case []obj:
		for _, item := range x {
			if HasAnyControlChar(item) {
				return true
			}
		}
	case obj:
		if x == nil {
			return false
		}
		for _, k := range x.keys {
			if HasControlChar(k) || HasAnyControlChar(x.get(k)) {
				return true
			}
		}
	case map[string]any:
		for k, val := range x {
			if HasControlChar(k) || HasAnyControlChar(val) {
				return true
			}
		}
	case map[string]string:
		for k, val := range x {
			if HasControlChar(k) || HasControlChar(val) {
				return true
			}
		}
	}
	return false
}

func hasControlChar(s string) bool { return HasControlChar(s) }

func hasAnyControlChar(v any) bool { return HasAnyControlChar(v) }

func isValidHeaderKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c <= 0x20 || c >= 0x7f || c == ':' || c == '"' || c == '\'' || c == '\\' || c == ',' || c == ';' || c == '=' || c == '{' || c == '}' || c == '[' || c == ']' || c == '#' {
			return false
		}
	}
	return true
}

func sanitizeHeaderValue(v any) (any, bool, bool) {
	switch val := v.(type) {
	case string:
		if HasControlChar(val) {
			return nil, false, false
		}
		return val, true, true
	case []any:
		items := make([]string, 0, len(val))
		for _, item := range val {
			s, ok := item.(string)
			if !ok || HasControlChar(s) {
				return nil, false, false
			}
			items = append(items, s)
		}
		return items, len(items) > 0, true
	case []string:
		items := make([]string, 0, len(val))
		for _, s := range val {
			if HasControlChar(s) {
				return nil, false, false
			}
			items = append(items, s)
		}
		return items, len(items) > 0, true
	default:
		return nil, false, false
	}
}

// SanitizeHTTPHeaders validates HTTP header names and string/string-slice
// values, returning a cleaned copy free of control characters and header
// syntax injection.
func SanitizeHTTPHeaders(raw map[string]any) (map[string]any, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	out := make(map[string]any, len(raw))
	for k, v := range raw {
		if !isValidHeaderKey(k) {
			return nil, false
		}
		clean, keep, ok := sanitizeHeaderValue(v)
		if !ok {
			return nil, false
		}
		if keep {
			out[k] = clean
		}
	}
	return out, true
}

func sanitizeOrderedHeaders(raw obj) (obj, bool) {
	if raw == nil {
		return nil, true
	}
	out := newObj()
	for _, k := range raw.keys {
		if !isValidHeaderKey(k) {
			return nil, false
		}
		clean, keep, ok := sanitizeHeaderValue(raw.get(k))
		if !ok {
			return nil, false
		}
		if keep {
			out.set(k, clean)
		}
	}
	return out, true
}

var forbiddenSingboxTypes = map[string]bool{
	"direct":   true,
	"block":    true,
	"dns":      true,
	"selector": true,
	"urltest":  true,
}

var forbiddenSingboxTopFields = map[string]bool{
	"netns":                true,
	"bind_interface":       true,
	"inet4_bind_address":   true,
	"inet6_bind_address":   true,
	"bind_address_no_port": true,
	"routing_mark":         true,
	"reuse_addr":           true,
	"protect_path":         true,
	"override_address":     true,
	"override_port":        true,
}

var forbiddenSingboxTLSFields = map[string]bool{
	"certificate_path": true,
	"key_path":         true,
	"certificate":      true,
	"key":              true,
	"acme":             true,
}

func isControlledSingboxField(lk string) bool {
	switch lk {
	case "type", "tag", "server", "server_port", "plugin", "plugin_opts", "tls", "transport", "headers", "detour":
		return true
	}
	return false
}

func strictPortInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, n >= 1 && n <= 65535
	case int64:
		return int(n), n >= 1 && n <= 65535
	case uint:
		return int(n), n >= 1 && n <= 65535
	case uint64:
		return int(n), n >= 1 && n <= 65535
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < 1 || n > 65535 {
			return 0, false
		}
		return int(n), true
	case json.Number:
		p, err := strconv.Atoi(string(n))
		return p, err == nil && p >= 1 && p <= 65535
	default:
		return 0, false
	}
}

func normalizeShadowsocksPlugin(raw string) (string, bool) {
	if HasControlChar(raw) {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", true
	case "obfs-local", "simple-obfs", "obfs":
		return "obfs-local", true
	case "v2ray-plugin":
		return "v2ray-plugin", true
	case "shadow-tls", "shadowtls":
		return "shadow-tls", true
	default:
		return "", false
	}
}

func sanitizeSingboxType(raw any) (string, bool) {
	rawType, ok := raw.(string)
	if !ok || HasControlChar(rawType) {
		return "", false
	}
	t := strings.ToLower(strings.TrimSpace(rawType))
	if t == "" || forbiddenSingboxTypes[t] {
		return "", false
	}
	return t, true
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func sanitizeKV(v any, fn func(keys []string, get func(string) any, set func(string, any)) bool) (any, bool, bool) {
	switch raw := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(raw))
		if !fn(mapKeys(raw), func(k string) any { return raw[k] }, func(k string, val any) { out[k] = val }) {
			return nil, false, false
		}
		return out, len(out) > 0, true
	case obj:
		if raw == nil {
			return nil, false, false
		}
		out := newObj()
		if !fn(raw.keys, raw.get, func(k string, val any) { out.set(k, val) }) {
			return nil, false, false
		}
		return out, len(out.keys) > 0, true
	default:
		return nil, false, false
	}
}

func sanitizeTLSValue(v any) (any, bool, bool) {
	return sanitizeKV(v, func(keys []string, get func(string) any, set func(string, any)) bool {
		seenECH := false
		for _, k := range keys {
			lk := strings.ToLower(k)
			if forbiddenSingboxTLSFields[lk] {
				continue
			}
			tv := get(k)
			if lk == "ech" {
				if seenECH {
					return false
				}
				seenECH = true
				if tv == nil {
					continue
				}
				cleanECH, keep, ok := sanitizeKV(tv, func(ekeys []string, eget func(string) any, eset func(string, any)) bool {
					for _, ek := range ekeys {
						if ev := eget(ek); !strings.EqualFold(ek, "config_path") && ev != nil {
							eset(ek, ev)
						}
					}
					return true
				})
				if !ok {
					return false
				}
				if keep {
					set("ech", cleanECH)
				}
				continue
			}
			if tv != nil {
				set(k, tv)
			}
		}
		return true
	})
}

func sanitizeHeadersValue(v any) (any, bool, bool) {
	switch raw := v.(type) {
	case map[string]any:
		h, ok := SanitizeHTTPHeaders(raw)
		return h, len(h) > 0, ok
	case obj:
		if raw == nil {
			return nil, false, false
		}
		h, ok := sanitizeOrderedHeaders(raw)
		return h, ok && len(h.keys) > 0, ok
	default:
		return nil, false, false
	}
}

func sanitizeTransportValue(v any) (any, bool, bool) {
	return sanitizeKV(v, func(keys []string, get func(string) any, set func(string, any)) bool {
		seenHeaders := false
		for _, k := range keys {
			lk := strings.ToLower(k)
			tv := get(k)
			if lk == "headers" {
				if seenHeaders {
					return false
				}
				seenHeaders = true
				if tv == nil {
					continue
				}
				h, keep, ok := sanitizeHeadersValue(tv)
				if !ok {
					return false
				}
				if keep {
					set("headers", h)
				}
				continue
			}
			if tv != nil {
				set(k, tv)
			}
		}
		return true
	})
}

func sanitizeSingboxField(t, k string, v any) (any, bool, bool) {
	lk := strings.ToLower(k)
	if forbiddenSingboxTopFields[lk] || v == nil {
		return nil, false, true
	}
	switch lk {
	case "type":
		return t, true, true
	case "tag":
		s, ok := v.(string)
		return s, ok, ok
	case "server":
		s, ok := v.(string)
		return s, ok && strings.TrimSpace(s) != "", ok && strings.TrimSpace(s) != ""
	case "server_port":
		p, ok := strictPortInt(v)
		return p, ok, ok
	case "plugin":
		if t != "shadowsocks" {
			return v, true, true
		}
		s, ok := v.(string)
		if !ok {
			return nil, false, false
		}
		norm, ok := normalizeShadowsocksPlugin(s)
		return norm, norm != "", ok
	case "tls":
		return sanitizeTLSValue(v)
	case "transport":
		return sanitizeTransportValue(v)
	case "headers":
		if t == "http" {
			return sanitizeHeadersValue(v)
		}
		return v, true, true
	default:
		return v, true, true
	}
}

func validShadowsocksPluginOpts(plugin string, rawOpts any, hasOpts bool) bool {
	if !IsShadowTLSPlugin(plugin) || !hasOpts {
		return true
	}
	opts, ok := rawOpts.(string)
	return ok && !ShadowTLSSpecHasControlChar(ParseShadowTLSPluginOpts(opts))
}

func sanitizeSingboxPairs(keys []string, get func(string) any, set func(string, any)) (string, bool) {
	var rawType any
	foundType := false
	for _, k := range keys {
		if strings.EqualFold(k, "type") {
			if foundType {
				return "", false
			}
			foundType = true
			rawType = get(k)
		}
	}
	t, ok := sanitizeSingboxType(rawType)
	if !foundType || !ok {
		return "", false
	}
	seen := map[string]bool{}
	for _, k := range keys {
		lk := strings.ToLower(k)
		if forbiddenSingboxTopFields[lk] {
			continue
		}
		outKey := k
		if isControlledSingboxField(lk) {
			if seen[lk] {
				return "", false
			}
			seen[lk] = true
			outKey = lk
		}
		clean, keep, ok := sanitizeSingboxField(t, lk, get(k))
		if !ok {
			return "", false
		}
		if keep {
			set(outKey, clean)
		}
	}
	return t, true
}

// SanitizeSingboxOutbound applies lightweight denylist sanitization to a
// sing-box proxy outbound map. It rejects forged built-in types, unauthorized
// shadowsocks plugins, invalid ports, invalid HTTP headers, and control
// characters; strips host/local-file escape fields; and preserves all other
// protocol and benign dial options intact.
func SanitizeSingboxOutbound(raw map[string]any) (map[string]any, bool) {
	if raw == nil {
		return nil, false
	}
	out := make(map[string]any, len(raw))
	t, ok := sanitizeSingboxPairs(mapKeys(raw), func(k string) any { return raw[k] }, func(k string, v any) { out[k] = v })
	if !ok {
		return nil, false
	}
	if t == "shadowsocks" {
		plugin, _ := out["plugin"].(string)
		rawOpts, hasOpts := out["plugin_opts"]
		if !validShadowsocksPluginOpts(plugin, rawOpts, hasOpts) {
			return nil, false
		}
	}
	if HasAnyControlChar(out) {
		return nil, false
	}
	return out, true
}

// sanitizeSingboxNode applies the same lightweight denylist sanitization to an
// ordered sing-box proxy object while preserving original key order.
func sanitizeSingboxNode(n obj) (obj, bool) {
	if n == nil {
		return nil, false
	}
	out := newObj()
	t, ok := sanitizeSingboxPairs(n.keys, n.get, func(k string, val any) { out.set(k, val) })
	if !ok {
		return nil, false
	}
	if t == "shadowsocks" && !validShadowsocksPluginOpts(out.s("plugin"), out.get("plugin_opts"), out.has("plugin_opts")) {
		return nil, false
	}
	if HasAnyControlChar(out) {
		return nil, false
	}
	return out, true
}

// isolateNodeTags guarantees that proxy node tags never collide with system
// reserved outbounds, policy groups (regions/scenes), or other proxy nodes.
// System outbounds and policy groups retain priority; byte-identical duplicate
// proxies with the same tag are deduplicated, while distinct colliding proxy
// nodes receive deterministic "#2", "#3", ... suffixes. Any detour referencing
// a renamed tag is updated to avoid dangling references, and the rename map is
// returned.
func (j *job) isolateNodeTags() map[string]string {
	reserved := reservedSystemTags()
	for _, r := range j.cfg.objects("regions") {
		if id := r.s("id"); id != "" {
			reserved.add(id)
		}
	}
	for _, g := range j.cfg.objects("groups") {
		if id := g.s("id"); id != "" {
			reserved.add(id)
		}
	}
	used := names()
	for k := range reserved {
		used.add(k)
	}
	seenExact := map[string][][]byte{}
	keptOriginal := map[string]bool{}
	renames := map[string]string{}
	out := make([]obj, 0, len(j.nodes))
	for _, n := range j.nodes {
		base := n.s("tag")
		if base == "" {
			base = "node"
		}
		raw := encode(n, false)
		duplicate := false
		for _, prev := range seenExact[base] {
			if bytes.Equal(prev, raw) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		seenExact[base] = append(seenExact[base], raw)
		tag := base
		for i := 2; used[tag]; i++ {
			tag = fmt.Sprintf("%s #%d", base, i)
		}
		used.add(tag)
		if tag == base {
			keptOriginal[base] = true
		} else {
			n.set("tag", tag)
			if !keptOriginal[base] && renames[base] == "" {
				renames[base] = tag
			}
		}
		out = append(out, n)
	}
	if len(renames) > 0 {
		for _, n := range out {
			if via := n.trim("detour"); via != "" {
				if renamed := renames[via]; renamed != "" {
					n.set("detour", renamed)
				}
			}
		}
	}
	j.nodes = out
	return renames
}
