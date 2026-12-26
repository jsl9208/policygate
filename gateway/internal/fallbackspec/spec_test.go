package fallbackspec

import (
	"slices"
	"testing"
)

func TestSpecNormalizeAndTopologicalOrder(t *testing.T) {
	spec := &Spec{
		Groups: []GroupSpec{
			{
				Tag:          "🚀 Scene-Top",
				Kind:         "scene",
				Members:      []string{"🇺🇸 US", "🇯🇵 JP"},
				AutoFailback: true,
			},
			{
				Tag:          "🇺🇸 US",
				Kind:         "region",
				Members:      []string{"US-Primary", "US-Backup"},
				IntervalSec:  2, // clamped to MinIntervalSec
				AutoFailback: true,
			},
			{
				Tag:          "🇯🇵 JP",
				Kind:         "region",
				Members:      []string{"JP-1"},
				AutoFailback: true,
			},
		},
	}
	spec.Normalize()
	if err := spec.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if spec.Version != SchemaVersion {
		t.Fatalf("version = %d, want %d", spec.Version, SchemaVersion)
	}
	if spec.Groups[1].IntervalSec != MinIntervalSec {
		t.Fatalf("interval = %d, want %d", spec.Groups[1].IntervalSec, MinIntervalSec)
	}
	if spec.Groups[0].MaxFailedTimes != DefaultMaxFailedTimes || spec.Groups[0].RecoverSuccessTimes != DefaultRecoverSuccessTimes {
		t.Fatalf("defaults not applied: %+v", spec.Groups[0])
	}
	order, err := spec.TopologicalOrder()
	if err != nil {
		t.Fatalf("TopologicalOrder failed: %v", err)
	}
	usPos := slices.Index(order, 1)
	jpPos := slices.Index(order, 2)
	scenePos := slices.Index(order, 0)
	if usPos > scenePos || jpPos > scenePos {
		t.Fatalf("expected child regions before parent scene, got order %v", order)
	}
}

func TestSpecBindConfigAndClone(t *testing.T) {
	orig := &Spec{
		Version: SchemaVersion,
		Groups: []GroupSpec{
			{Tag: "EU", Kind: "region", Members: []string{"EU-1", "EU-2"}, AutoFailback: true},
		},
	}
	raw := []byte(`{"outbounds":[]}`)
	bound := orig.BindConfig(raw)
	if bound.ConfigSHA256 != ConfigDigest(raw) {
		t.Fatalf("digest mismatch: got %q", bound.ConfigSHA256)
	}
	bound.Groups[0].Members[0] = "MUTATED"
	if orig.Groups[0].Members[0] != "EU-1" {
		t.Fatalf("BindConfig did not deep-copy Members")
	}
}
