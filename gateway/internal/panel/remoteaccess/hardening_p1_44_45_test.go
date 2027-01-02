package remoteaccess

import (
	"context"
	"testing"
	"time"
)

func TestValidateSkipsOrphanGrantsWhenDisabled(t *testing.T) {
	a := service(t)
	policy := M{
		"devices": M{
			"phone": M{"clients": []any{"surge"}},
		},
	}
	disabledCfg := M{
		"enabled": false,
		"mode":    "managed",
		"endpoints": []any{
			M{"id": "main", "listen_port": 4443},
		},
		"grants": []any{
			M{"id": "grant-orphan", "device_id": "deleted-device", "targets": []any{"clash"}},
			M{"id": "grant-narrowed", "device_id": "phone", "targets": []any{"clash"}},
		},
	}
	if code := a.validate(disabledCfg, policy, M{}); code != "" {
		t.Fatalf("disabled remote access should not be blocked by orphaned/narrowed grants, got %q", code)
	}

	enabledOrphan := M{
		"enabled": true,
		"mode":    "managed",
		"endpoints": []any{
			M{"id": "main", "listen_port": 4443},
		},
		"grants": []any{
			M{"id": "grant-orphan", "device_id": "deleted-device", "targets": []any{"clash"}},
		},
	}
	if code := a.validate(enabledOrphan, policy, M{}); code != "RA_VALIDATION_FAILED" {
		t.Fatalf("enabled remote access with orphaned grant should fail validation, got %q", code)
	}
}

func TestAcmeStatusIsolatesFqdnFingerprintsAndSuppressesUnpublishedPendingDelivery(t *testing.T) {
	a := service(t)
	const fqA = "alpha.example.test"
	const fqB = "beta.example.test"
	if err := a.mkdir("acme/production"); err != nil {
		t.Fatal(err)
	}
	notBefore := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	notAfter := time.Now().Add(60 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if err := a.save("acme/production/current", M{
		"fqdn":        fqB,
		"latest_fqdn": fqB,
		"by_fqdn": M{
			fqA: M{
				"fqdn":        fqA,
				"environment": "production",
				"generation":  "acme-prod-alpha",
				"leaf_sha256": "aaaa",
				"not_before":  notBefore,
				"not_after":   notAfter,
			},
			fqB: M{
				"fqdn":        fqB,
				"environment": "production",
				"generation":  "acme-prod-beta",
				"leaf_sha256": "bbbb",
				"not_before":  notBefore,
				"not_after":   notAfter,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.save("acme/production/state", M{
		"environment":                  "production",
		"status":                       "delivery_pending",
		"fqdn":                         fqA,
		"gateway_installed_fqdn":       fqA,
		"gateway_installed_sha256":     "aaaa",
		"gateway_installed_generation": "acme-prod-alpha",
		"pending_delivery_fqdn":        fqB,
		"pending_delivery_generation":  "acme-prod-beta",
		"pending_delivery_leaf_sha256": "bbbb",
		"delivery_next_retry_at":       time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
		"pending_delivery_by_fqdn": M{
			fqB: M{"generation": "acme-prod-beta", "leaf_sha256": "bbbb"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Active config is disabled (unpublished): querying fqB must NOT expose fqA's installed fingerprint
	// nor show a stale pending_delivery loop for unpublished fqB.
	if err := a.save("active", M{"config": M{"enabled": false, "mode": "managed", "fqdn": ""}}); err != nil {
		t.Fatal(err)
	}
	statusB := obj(a.acmeStatus(fqB)["production"])
	if statusB["gateway_installed_sha256"] != "" || statusB["gateway_installed_generation"] != "" {
		t.Fatalf("cross-FQDN installed fingerprint leaked to %s: %+v", fqB, statusB)
	}
	if statusB["pending_delivery_generation"] != "" || statusB["delivery_next_retry_at"] != nil {
		t.Fatalf("unpublished FQDN should not report pending_delivery: %+v", statusB)
	}
	if statusB["status"] != "valid" {
		t.Fatalf("expected unpublished valid cert status to downgrade from delivery_pending to valid, got %v", statusB["status"])
	}

	// Calling deliver() while unpublished should be a no-op and self-heal stale pending_delivery_by_fqdn[fqB].
	if res := a.deliver(context.Background(), M{"environment": "production", "fqdn": fqB, "generation": "acme-prod-beta", "leaf_sha256": "bbbb"}); res != nil {
		t.Fatalf("expected nil deliver result when unpublished, got %+v", res)
	}
	st := a.load("acme/production/state")
	if obj(st["pending_delivery_by_fqdn"])[fqB] != nil || str(st, "pending_delivery_generation") != "" {
		t.Fatalf("expected stale pending delivery for unpublished FQDN to be cleared, got %+v", st)
	}
}
