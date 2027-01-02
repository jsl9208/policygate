package render

import (
	"maps"
	"path"
	"strings"
	"unicode"
)

// SurgeSources returns an independent copy of the default category mappings
// for the panel. Include the multi-list rule using the same URLs we render.
func SurgeSources() map[string]string {
	out := maps.Clone(surgeSources)
	const category = "category-ai-!cn"
	_, urls := (job{target: "surge"}).source(newObj("type", "geosite", "category", category))
	for i, u := range urls {
		urls[i] = strings.TrimSuffix(path.Base(u), ".list")
	}
	out[category] = strings.Join(urls, ", ")
	return out
}

func assignment(line string) (string, string) {
	s := strings.TrimSpace(line)
	if strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
		return "", ""
	}
	k, v, ok := strings.Cut(s, "=")
	if !ok {
		return "", ""
	}
	return strings.TrimSpace(k), v
}

func parseProxy(line string) proxyRef {
	name, rhs := assignment(line)
	for _, p := range strings.Split(rhs, ",") {
		k, v := assignment(p)
		if strings.EqualFold(k, "underlying-proxy") {
			v = strings.TrimSpace(v)
			return proxyRef{name, detour(v), v != ""}
		}
	}
	return proxyRef{name: name}
}

// Quotes can open at token boundaries or immediately after an option's
// equals sign. Apostrophes inside unquoted proxy names are literal.
func unquoted(s string, delimiter byte) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		} else if c == delimiter {
			return i
		} else if c == '\'' || c == '"' {
			prefix := strings.TrimSpace(s[:i])
			k, v, ok := strings.Cut(prefix, "=")
			if delimiter == '=' || prefix == "" || ok && k != "" && v == "" {
				quote = c
			}
		}
	}
	return -1
}

// CutSurgeField splits a Surge assignment or comma-separated field at the
// first delimiter outside a quoted value.
func CutSurgeField(s string, delimiter byte) (string, string, bool) {
	if i := unquoted(s, delimiter); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

func parseGroup(line string) group {
	id, rhs := assignment(line)
	g := group{id: id, kind: "extra", line: line}
	for rhs != "" {
		token, rest, _ := CutSurgeField(rhs, ',')
		rhs = rest
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if g.typ == "" {
			g.typ = token
			g.subnet = strings.EqualFold(token, "subnet")
			continue
		}
		i := unquoted(token, '=')
		if i <= 0 {
			if !g.subnet {
				g.children = append(g.children, token)
			}
			continue
		}
		g.options = append(g.options, token)
		v := strings.TrimSpace(token[i+1:])
		if len(v) > 1 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
		switch strings.ToLower(strings.TrimSpace(token[:i])) {
		case "policy-path", "policy-regex-filter", "include-other-group":
			g.dynamic = g.dynamic || v != ""
		case "include-all-proxies":
			g.dynamic = g.dynamic || v == "1" || strings.EqualFold(v, "true")
		}
	}
	if g.typ == "" {
		return group{}
	}
	return g
}

func (g group) hasOption(name string) bool {
	for _, opt := range g.options {
		if key, _ := assignment(opt); strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

func appendSurgeExtraSection(lines []string, header string, extra obj, key string) []string {
	if extra == nil || !extra.has(key) || extra.get(key) == nil {
		return lines
	}
	rawItems, ok := extra.get(key).([]any)
	if !ok {
		fail("Surge 附加段落必须是字符串列表")
	}
	var valid []string
	for _, raw := range rawItems {
		item, ok := raw.(string)
		if !ok {
			fail("Surge 附加段落必须是字符串列表")
		}
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if strings.IndexFunc(item, func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) >= 0 ||
			(strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")) {
			fail("Surge 附加段落包含非法格式或控制字符")
		}
		valid = append(valid, s)
	}
	if len(valid) == 0 {
		return lines
	}
	lines = append(lines, "", "["+header+"]")
	return append(lines, valid...)
}

func (j job) surge() string {
	j.resolve()
	j.isolateNodeTags()
	extra := j.overlay.sub("surge")
	lines := []string{"[General]"}
	section := func(o obj) {
		for _, k := range o.keys {
			lines = append(lines, k+" = "+o.s(k))
		}
	}
	if general := extra.sub("general_extra"); general != nil {
		section(general)
	} else {
		lines = append(lines, "loglevel = notify", "skip-proxy = 127.0.0.1, localhost", "ipv6 = false")
	}
	lines = append(lines, "", "[Proxy]")
	var proxyLines []string
	for _, n := range j.nodes {
		proxyLines = append(proxyLines, surgeProxy(n))
	}
	proxyLines = append(proxyLines, "COMPATIBLE = direct")
	proxyLines = append(proxyLines, extra.list("extra_proxies")...)
	for _, n := range j.overlay.sub("nodes").objects("surge") {
		if n.truth("line") {
			proxyLines = append(proxyLines, n.s("line"))
		}
	}
	groups, raw, known := j.clientGroups()
	rules, _ := j.clientRules(known)
	iconCfg := j.cfg.sub("group_icons")
	rawHasIcon := make([]bool, len(raw))
	rawAutoIcons := make([]string, len(raw))
	for i, g := range raw {
		rawHasIcon[i], rawAutoIcons[i] = rawGroupEffectiveIcon(g, iconCfg)
	}
	if renameMap := j.buildEmojiStripMap(groups, raw, rawHasIcon, nil); len(renameMap) > 0 {
		applyClientGroupRenames(renameMap, groups, raw, known, rules, nil, nil, true)
		for i, pl := range proxyLines {
			proxyLines[i] = rewriteSurgeProxyUnderlying(pl, renameMap)
		}
	}
	lines = append(lines, proxyLines...)
	lines = append(lines, "", "[Proxy Group]")
	for _, g := range groups {
		line := g.s("name") + " = " + g.s("type") + ", " + strings.Join(g.get("proxies").([]string), ", ")
		if g.truth("url") {
			line += ", url = " + g.s("url") + ", interval = " + g.s("interval")
			if g.s("type") == "fallback" {
				line += ", timeout = 5"
			} else {
				line += ", tolerance = " + g.s("tolerance")
			}
		}
		if icon := g.s("icon"); icon != "" {
			line += ", icon-url=" + icon
		}
		lines = append(lines, line)
	}
	for i, g := range raw {
		line := g.line
		if !g.subnet {
			if (strings.EqualFold(g.typ, "url-test") || strings.EqualFold(g.typ, "fallback")) && !g.hasOption("url") {
				g.options = append(g.options, "url = "+j.delay(nil))
			}
			line = g.id + " = " + g.typ + ", " + strings.Join(append(g.children, g.options...), ", ")
		}
		if !g.hasOption("icon-url") && rawAutoIcons[i] != "" {
			line += ", icon-url=" + rawAutoIcons[i]
		}
		lines = append(lines, line)
	}
	lines = append(lines, "", "[Rule]")
	lines = append(lines, rules...)
	if host := extra.sub("host"); host != nil {
		lines = append(lines, "", "[Host]")
		section(host)
	}
	lines = appendSurgeExtraSection(lines, "URL Rewrite", extra, "url_rewrite")
	lines = appendSurgeExtraSection(lines, "SSID Setting", extra, "ssid_setting")
	if mitm := extra.sub("mitm"); mitm != nil {
		lines = append(lines, "", "[MITM]")
		section(mitm)
	}
	for _, s := range extra.list("wireguard_sections") {
		s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
		if s == "" {
			continue
		}
		lines = append(lines, "")
		lines = append(lines, strings.Split(s, "\n")...)
	}
	cleanSurge(lines)
	return strings.Join(lines, "\n") + "\n"
}

func onlyCompatibleMembers(members []string) bool {
	if len(members) == 0 {
		return false
	}
	for _, m := range members {
		if !strings.EqualFold(strings.TrimSpace(m), "COMPATIBLE") {
			return false
		}
	}
	return true
}

func cleanSurge(lines []string) {
	sections := make([]string, len(lines))
	var section string
	for i, line := range lines {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) > 2 {
			section = s[1 : len(s)-1]
			continue
		}
		if s != "" && !strings.HasPrefix(s, "#") && !strings.HasPrefix(s, ";") && !strings.HasPrefix(s, "//") {
			sections[i] = section
		}
	}
	for {
		defined := names()
		known := names("DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP")
		for i, s := range sections {
			if s == "Proxy" || s == "Proxy Group" {
				k, _ := assignment(lines[i])
				if before, _, ok := strings.Cut(lines[i], " = "); ok {
					k = strings.TrimSpace(before)
				}
				if k != "" {
					defined.add(k)
					known.add(k)
				}
			}
		}
		changed := false
		for i, line := range lines {
			switch sections[i] {
			case "Proxy":
				ref := parseProxy(line)
				if ref.hasRaw && (!defined[ref.via] || ref.name == ref.via || ref.via == "COMPATIBLE") {
					lines[i] = "# [skipped: underlying-proxy '" + ref.via + "' not available in Surge] " + line
					sections[i] = ""
					changed = true
				}
			case "Proxy Group":
				g := parseGroup(line)
				if g.id == "" || g.subnet {
					continue
				}
				var kept []string
				for _, m := range g.children {
					if m != g.id && known[m] {
						kept = append(kept, m)
					}
				}
				if len(kept) == 0 && !g.dynamic {
					lines[i] = "# [skipped: no available members] " + line
					sections[i] = ""
					changed = true
				} else {
					newTyp := g.typ
					if strings.EqualFold(newTyp, "smart") && !g.dynamic && onlyCompatibleMembers(kept) {
						newTyp = "select"
					}
					if len(kept) != len(g.children) || newTyp != g.typ {
						lines[i] = g.id + " = " + newTyp + ", " + strings.Join(append(kept, g.options...), ", ")
						changed = true
					}
				}
			}
		}
		if changed {
			continue
		}
		for i, line := range lines {
			if sections[i] != "Rule" {
				continue
			}
			if policy, ok := extractSurgeRulePolicy(line, known); ok && !known[policy] {
				lines[i] = "# [skipped: policy '" + policy + "' not available in Surge] " + line
			}
		}
		return
	}
}

// stripSurgeSlashComment removes an inline "// ..." comment outside double
// quotes without breaking URL schemes such as "http://" or "https://".
func stripSurgeSlashComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote {
			if c == '\\' && i+1 < len(line) {
				i++
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return strings.TrimRight(line[:i], " \t")
			}
		}
	}
	return line
}

// splitSurgeTopLevel splits a Surge rule line on commas at parenthesis depth 0
// while respecting quoted strings and nested compound rules like AND/OR/NOT.
func splitSurgeTopLevel(line string) ([]string, bool) {
	var parts []string
	start := 0
	depth := 0
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote {
			if c == '\\' && i+1 < len(line) {
				i++
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, line[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 || inQuote {
		return nil, false
	}
	parts = append(parts, line[start:])
	return parts, true
}

func stripSurgeTrailingComment(token string) string {
	for i := 0; i < len(token); i++ {
		if (token[i] == '#' || token[i] == ';') && (i == 0 || token[i-1] == ' ' || token[i-1] == '\t') {
			return strings.TrimSpace(token[:i])
		}
	}
	return strings.TrimSpace(token)
}

func extractSurgeRulePolicy(line string, known set) (string, bool) {
	cleaned := strings.TrimSpace(stripSurgeSlashComment(line))
	if cleaned == "" {
		return "", false
	}
	parts, ok := splitSurgeTopLevel(cleaned)
	if !ok || len(parts) < 2 {
		return "", false
	}
	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
	idx := 2
	if ruleType == "FINAL" {
		idx = 1
	}
	if len(parts) <= idx {
		return "", false
	}
	policy := strings.TrimSpace(parts[idx])
	if policy == "" {
		return "", false
	}
	if known[policy] {
		return policy, true
	}
	policy = stripSurgeTrailingComment(policy)
	if policy == "" {
		return "", false
	}
	return policy, true
}
