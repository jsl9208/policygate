package compiler

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

// marshalPolicyPreservingComments serializes next while grafting document,
// mapping, and sequence comments (and existing mapping key order) from
// existingRaw onto the freshly built AST. When existingRaw is missing or cannot
// be parsed cleanly, or if semantic equivalence verification fails, it safely
// falls back to marshalPolicy(next).
func marshalPolicyPreservingComments(existingRaw []byte, next api.M) ([]byte, error) {
	freshRaw, err := marshalPolicy(next)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(existingRaw)) == 0 {
		return freshRaw, nil
	}

	var oldDoc yaml.Node
	oldDec := yaml.NewDecoder(bytes.NewReader(existingRaw))
	if oldDec.Decode(&oldDoc) != nil || len(oldDoc.Content) != 1 ||
		oldDoc.Content[0].Kind != yaml.MappingNode || oldDec.Decode(new(yaml.Node)) != io.EOF {
		return freshRaw, nil
	}
	sanitizeFlowCollectionComments(oldDoc.Content[0])

	var nextDoc yaml.Node
	if err := yaml.Unmarshal(freshRaw, &nextDoc); err != nil ||
		len(nextDoc.Content) != 1 || nextDoc.Content[0].Kind != yaml.MappingNode {
		return freshRaw, nil
	}

	nextDoc.HeadComment = oldDoc.HeadComment
	nextDoc.LineComment = oldDoc.LineComment
	nextDoc.FootComment = oldDoc.FootComment

	oldRoot, nextRoot := oldDoc.Content[0], nextDoc.Content[0]
	nextRoot.HeadComment = oldRoot.HeadComment
	nextRoot.LineComment = oldRoot.LineComment
	nextRoot.FootComment = oldRoot.FootComment

	// Preserve a blank-line-separated file preamble attached to the old first key
	// if that first key no longer exists in nextRoot.
	var detachedPreamble string
	if len(oldRoot.Content) >= 2 && oldRoot.Content[0].Kind == yaml.ScalarNode {
		firstOldKey := oldRoot.Content[0].Value
		if yamlMapGet(nextRoot, firstOldKey) == nil {
			if idx := strings.Index(oldRoot.Content[0].HeadComment, "\n\n"); idx >= 0 {
				detachedPreamble = strings.TrimSpace(oldRoot.Content[0].HeadComment[:idx])
			}
		}
	}

	mergeYAMLComments(oldRoot, nextRoot, "")

	if detachedPreamble != "" && len(nextRoot.Content) >= 2 {
		nextRoot.Content[0].HeadComment = prependYAMLComment(detachedPreamble, nextRoot.Content[0].HeadComment)
	}

	sanitizeFlowCollectionComments(nextRoot)

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&nextDoc); err != nil {
		return freshRaw, nil
	}
	if err := enc.Close(); err != nil {
		return freshRaw, nil
	}
	merged := buf.Bytes()

	var freshVal, mergedVal any
	if yaml.Unmarshal(freshRaw, &freshVal) != nil ||
		yaml.Unmarshal(merged, &mergedVal) != nil ||
		!store.YAMLValuesEqual(freshVal, mergedVal) {
		return freshRaw, nil
	}
	return merged, nil
}

func prependYAMLComment(prefix, existing string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return existing
	}
	if strings.TrimSpace(existing) == "" {
		return prefix
	}
	return prefix + "\n\n" + existing
}

func resolveYAMLNode(n *yaml.Node) *yaml.Node {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode && n.Alias != nil && depth < 16; depth++ {
		n = n.Alias
	}
	return n
}

func yamlMapScalar(m *yaml.Node, key string) string {
	v := resolveYAMLNode(yamlMapGet(m, key))
	if v == nil || v.Kind != yaml.ScalarNode {
		return ""
	}
	return strings.TrimSpace(v.Value)
}

func joinYAMLPath(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + "." + child
}

func mergeYAMLComments(oldNode, nextNode *yaml.Node, path string) {
	oldNode = resolveYAMLNode(oldNode)
	if oldNode == nil || nextNode == nil {
		return
	}
	switch nextNode.Kind {
	case yaml.MappingNode:
		if oldNode.Kind == yaml.MappingNode {
			mergeMappingComments(oldNode, nextNode, path)
		}
	case yaml.SequenceNode:
		if oldNode.Kind == yaml.SequenceNode {
			mergeSequenceComments(oldNode, nextNode, path)
		}
	}
}

func mergeMappingComments(oldMap, nextMap *yaml.Node, path string) {
	type pair struct {
		k, v *yaml.Node
	}

	oldPairs := make(map[string]pair, len(oldMap.Content)/2)
	oldOrder := make([]string, 0, len(oldMap.Content)/2)
	for i := 0; i+1 < len(oldMap.Content); i += 2 {
		ok, ov := oldMap.Content[i], oldMap.Content[i+1]
		if ok.Kind != yaml.ScalarNode || ok.Tag == "!!merge" {
			continue
		}
		if _, dup := oldPairs[ok.Value]; dup {
			continue
		}
		oldPairs[ok.Value] = pair{k: ok, v: ov}
		oldOrder = append(oldOrder, ok.Value)
	}

	nextPairs := make(map[string]pair, len(nextMap.Content)/2)
	nextOrder := make([]string, 0, len(nextMap.Content)/2)
	for i := 0; i+1 < len(nextMap.Content); i += 2 {
		nk, nv := nextMap.Content[i], nextMap.Content[i+1]
		if nk.Kind != yaml.ScalarNode {
			continue
		}
		nextPairs[nk.Value] = pair{k: nk, v: nv}
		nextOrder = append(nextOrder, nk.Value)
	}

	// Preserve existing key order for surviving keys, and insert new keys near
	// their canonical successor in nextOrder.
	orderedKeys := make([]string, 0, len(nextOrder))
	inResult := make(map[string]bool, len(nextOrder))
	for _, key := range oldOrder {
		if _, exists := nextPairs[key]; exists {
			orderedKeys = append(orderedKeys, key)
			inResult[key] = true
		}
	}
	for idx, key := range nextOrder {
		if inResult[key] {
			continue
		}
		insertAt := len(orderedKeys)
		for j := idx + 1; j < len(nextOrder); j++ {
			if pos := slices.Index(orderedKeys, nextOrder[j]); pos >= 0 {
				insertAt = pos
				break
			}
		}
		orderedKeys = slices.Insert(orderedKeys, insertAt, key)
		inResult[key] = true
	}

	rebuilt := make([]*yaml.Node, 0, len(orderedKeys)*2)
	for _, key := range orderedKeys {
		np := nextPairs[key]
		if op, existed := oldPairs[key]; existed {
			np.k.HeadComment = op.k.HeadComment
			np.k.LineComment = op.k.LineComment
			np.k.FootComment = op.k.FootComment
			if op.k.Tag == np.k.Tag && op.k.Value == np.k.Value {
				np.k.Style = op.k.Style &^ yaml.FlowStyle
			}
			transferValueComments(op.k, op.v, np.k, np.v, joinYAMLPath(path, key))
		}
		rebuilt = append(rebuilt, np.k, np.v)
	}
	nextMap.Content = rebuilt
}

func transferValueComments(oldKey, oldVal, nextKey, nextVal *yaml.Node, childPath string) {
	if oldVal == nil || nextVal == nil {
		return
	}
	oldResolved := resolveYAMLNode(oldVal)
	switch nextVal.Kind {
	case yaml.ScalarNode:
		nextVal.HeadComment = oldVal.HeadComment
		nextVal.LineComment = oldVal.LineComment
		nextVal.FootComment = oldVal.FootComment
		if oldResolved != nil && oldResolved.Kind == yaml.ScalarNode &&
			oldResolved.Tag == nextVal.Tag && oldResolved.Value == nextVal.Value {
			nextVal.Style = oldResolved.Style &^ yaml.FlowStyle
		}
	case yaml.MappingNode, yaml.SequenceNode:
		nextVal.HeadComment = oldVal.HeadComment
		nextVal.FootComment = oldVal.FootComment
		if len(nextVal.Content) == 0 {
			nextVal.LineComment = oldVal.LineComment
		} else if oldVal.LineComment != "" {
			if nextKey.LineComment == "" {
				nextKey.LineComment = oldVal.LineComment
			} else if nextKey.LineComment != oldVal.LineComment {
				nextKey.HeadComment = appendYAMLComment(nextKey.HeadComment, oldVal.LineComment)
			}
		}
		mergeYAMLComments(oldResolved, nextVal, childPath)
	}
}

func mergeSequenceComments(oldSeq, nextSeq *yaml.Node, path string) {
	oldItems := oldSeq.Content
	nextItems := nextSeq.Content
	if len(oldItems) == 0 || len(nextItems) == 0 {
		return
	}

	used := make([]bool, len(oldItems))
	matched := make([]int, len(nextItems))
	for i := range matched {
		matched[i] = -1
	}

	// Pass 1: exact 1-to-1 identity match (scalars by tag+value, mappings by unique key).
	for ni, nv := range nextItems {
		if nv.Kind == yaml.ScalarNode {
			for oi, ov := range oldItems {
				if used[oi] {
					continue
				}
				or := resolveYAMLNode(ov)
				if or != nil && or.Kind == yaml.ScalarNode && or.Tag == nv.Tag && or.Value == nv.Value {
					matched[ni] = oi
					used[oi] = true
					break
				}
			}
			continue
		}
		if nv.Kind == yaml.MappingNode {
			idKey, idVal := sequenceItemIdentity(nv, path)
			if idVal == "" {
				continue
			}
			for oi, ov := range oldItems {
				if used[oi] {
					continue
				}
				or := resolveYAMLNode(ov)
				if or != nil && or.Kind == yaml.MappingNode {
					ok, oval := sequenceItemIdentity(or, path)
					if ok == idKey && oval == idVal {
						matched[ni] = oi
						used[oi] = true
						break
					}
				}
			}
		}
	}

	// Pass 2: exact semantic deep-equal match for remaining non-scalar items.
	oldDecoded := make([]any, len(oldItems))
	oldDecodedOK := make([]bool, len(oldItems))
	for oi, ov := range oldItems {
		if used[oi] || ov.Kind == yaml.ScalarNode {
			continue
		}
		var v any
		if ov.Decode(&v) == nil {
			oldDecoded[oi] = v
			oldDecodedOK[oi] = true
		}
	}
	for ni, nv := range nextItems {
		if matched[ni] >= 0 || nv.Kind == yaml.ScalarNode {
			continue
		}
		var nextVal any
		if nv.Decode(&nextVal) != nil {
			continue
		}
		for oi := range oldItems {
			if used[oi] || !oldDecodedOK[oi] {
				continue
			}
			if store.YAMLValuesEqual(oldDecoded[oi], nextVal) {
				matched[ni] = oi
				used[oi] = true
				break
			}
		}
	}

	// Pass 3: stable structural selector match for edited untagged mapping items.
	oldSelectors := make([]string, len(oldItems))
	for oi, ov := range oldItems {
		if used[oi] {
			continue
		}
		if or := resolveYAMLNode(ov); or != nil && or.Kind == yaml.MappingNode {
			oldSelectors[oi] = sequenceItemSelectorKey(or, path)
		}
	}
	for ni, nv := range nextItems {
		if matched[ni] >= 0 || nv.Kind != yaml.MappingNode {
			continue
		}
		sel := sequenceItemSelectorKey(nv, path)
		if sel == "" {
			continue
		}
		nextIDKey, nextIDVal := sequenceItemIdentity(nv, path)
		for oi, ov := range oldItems {
			if used[oi] || oldSelectors[oi] == "" || oldSelectors[oi] != sel {
				continue
			}
			if or := resolveYAMLNode(ov); or != nil && or.Kind == yaml.MappingNode {
				oldIDKey, oldIDVal := sequenceItemIdentity(or, path)
				if nextIDKey != "" && oldIDKey == nextIDKey && nextIDVal != "" && oldIDVal != "" && nextIDVal != oldIDVal {
					continue
				}
			}
			matched[ni] = oi
			used[oi] = true
			break
		}
	}

	// Apply comments from each matched old item onto its corresponding next item.
	for ni, nv := range nextItems {
		oi := matched[ni]
		if oi < 0 {
			continue
		}
		ov := oldItems[oi]
		or := resolveYAMLNode(ov)
		switch nv.Kind {
		case yaml.ScalarNode:
			nv.HeadComment = ov.HeadComment
			nv.LineComment = ov.LineComment
			nv.FootComment = ov.FootComment
			if or != nil && or.Kind == yaml.ScalarNode && or.Tag == nv.Tag && or.Value == nv.Value {
				nv.Style = or.Style &^ yaml.FlowStyle
			}
		case yaml.MappingNode, yaml.SequenceNode:
			nv.HeadComment = ov.HeadComment
			nv.FootComment = ov.FootComment
			if len(nv.Content) == 0 {
				nv.LineComment = ov.LineComment
			} else if ov.LineComment != "" {
				nv.HeadComment = appendYAMLComment(nv.HeadComment, ov.LineComment)
			}
			mergeYAMLComments(or, nv, path)
		}
	}
}

func sequenceItemIdentity(m *yaml.Node, path string) (string, string) {
	switch path {
	case "routes", "client_routes", "dns.servers":
		if tag := yamlMapScalar(m, "tag"); tag != "" {
			return "tag", tag
		}
	case "scenes", "regions.list":
		if name := yamlMapScalar(m, "name"); name != "" {
			return "name", name
		}
	case "devices":
		for _, k := range []string{"id", "name", "mac", "ip"} {
			if v := yamlMapScalar(m, k); v != "" {
				return k, v
			}
		}
	default:
		if tag := yamlMapScalar(m, "tag"); tag != "" {
			return "tag", tag
		}
		if name := yamlMapScalar(m, "name"); name != "" {
			return "name", name
		}
	}
	return "", ""
}

func sequenceItemSelectorKey(m *yaml.Node, path string) string {
	var raw map[string]any
	if m.Decode(&raw) != nil || len(raw) == 0 {
		return ""
	}
	var exclude map[string]bool
	switch path {
	case "routes":
		exclude = map[string]bool{"to": true, "why": true, "surge": true, "tag": true}
	case "client_routes":
		exclude = map[string]bool{"to": true, "why": true, "enabled": true, "note": true, "tag": true}
	case "dns.rules":
		exclude = map[string]bool{"server": true, "action": true, "disable_cache": true, "rewrite_ttl": true}
	default:
		return ""
	}
	sel := make(map[string]any, len(raw))
	for k, v := range raw {
		if exclude[k] {
			continue
		}
		sel[k] = v
	}
	if len(sel) == 0 {
		return ""
	}
	b, err := json.Marshal(sel)
	if err != nil {
		return ""
	}
	return path + ":" + string(b)
}
