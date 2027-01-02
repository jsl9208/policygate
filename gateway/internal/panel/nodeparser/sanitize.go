package nodeparser

import (
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/pkg/render"
)

// ReservedOutboundTags returns the canonical set of system outbound tags that
// external subscriptions and policy groups must never shadow.
func ReservedOutboundTags() map[string]bool {
	return render.ReservedOutboundTags()
}

func hasControlChar(s string) bool { return render.HasControlChar(s) }

func hasAnyControlChar(v any) bool { return render.HasAnyControlChar(v) }

func sanitizeHTTPHeaders(raw api.M) (api.M, bool) { return render.SanitizeHTTPHeaders(raw) }

// SanitizeSingboxOutbound applies single-source lightweight denylist
// sanitization shared with pkg/render.
func SanitizeSingboxOutbound(raw api.M) (api.M, bool) {
	return render.SanitizeSingboxOutbound(raw)
}

// sanitizeCachedOutbound defensively strips host/dialer/TLS-file escape fields
// from legacy or tampered subscription cache entries before merging.
func sanitizeCachedOutbound(o api.M) (api.M, bool) {
	if o == nil {
		return nil, false
	}
	_, hasServer := o["server"]
	_, hasPort := o["server_port"]
	if strings.TrimSpace(api.S(o, "type")) == "" && !hasServer && !hasPort {
		// Preserve minimal synthetic cache records (e.g. unit-test fixtures
		// like {"tag":"edge"}) while rejecting control characters and stripping
		// any unexpected fields.
		if hasAnyControlChar(o) {
			return nil, false
		}
		clean := api.M{}
		for _, k := range []string{"tag", "detour"} {
			if raw, exists := o[k]; exists && raw != nil {
				s, ok := raw.(string)
				if !ok {
					return nil, false
				}
				clean[k] = s
			}
		}
		return clean, true
	}
	return render.SanitizeSingboxOutbound(o)
}
