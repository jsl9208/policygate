package devices

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/store"
)

func generateTestEd25519PEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "unit-test")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestSSHKeyPathAllowlistAndUniformSanitizedErrors(t *testing.T) {
	secDir := t.TempDir()
	outsideDir := t.TempDir()
	validPEM := generateTestEd25519PEM(t)

	// Allowed key inside secretsDir (including nested non-forbidden subdir).
	allowedKey := filepath.Join(secDir, "router_keys", "custom_id")
	if err := os.MkdirAll(filepath.Dir(allowedKey), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(allowedKey, []byte(validPEM)); err != nil {
		t.Fatal(err)
	}

	raw, signer, fp, err := ReadAndValidateOpenWrtKeyPath(allowedKey, secDir)
	if err != nil || raw == "" || signer == nil || fp == "" {
		t.Fatalf("expected allowed key inside secretsDir to succeed for OpenWrt, err=%v", err)
	}
	if _, _, _, err := ReadAndValidateASUSKeyPath(allowedKey, secDir); err != nil {
		t.Fatalf("expected allowed key inside secretsDir to succeed for ASUS, err=%v", err)
	}

	// Prepare forbidden / attack paths.
	outsideKey := filepath.Join(outsideDir, "outside_id")
	if err := store.AtomicWrite(outsideKey, []byte(validPEM)); err != nil {
		t.Fatal(err)
	}
	symToAllowed := filepath.Join(secDir, "sym_inside")
	if err := os.Symlink(allowedKey, symToAllowed); err != nil {
		t.Fatal(err)
	}
	symToOutside := filepath.Join(secDir, "sym_outside")
	if err := os.Symlink(outsideKey, symToOutside); err != nil {
		t.Fatal(err)
	}
	nonPEM := filepath.Join(secDir, "not_a_key.txt")
	if err := store.AtomicWrite(nonPEM, []byte("plain text not a key")); err != nil {
		t.Fatal(err)
	}
	reservedOpenWrt := filepath.Join(secDir, "openwrt_id")
	if err := store.AtomicWrite(reservedOpenWrt, []byte(validPEM)); err != nil {
		t.Fatal(err)
	}
	reservedASUS := filepath.Join(secDir, "asus_id")
	if err := store.AtomicWrite(reservedASUS, []byte(validPEM)); err != nil {
		t.Fatal(err)
	}
	raKey := filepath.Join(secDir, "remote-access", "cert.key")
	if err := os.MkdirAll(filepath.Dir(raKey), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(raKey, []byte(validPEM)); err != nil {
		t.Fatal(err)
	}
	sshDirKey := filepath.Join(secDir, "ssh", "id_ed25519")
	if err := os.MkdirAll(filepath.Dir(sshDirKey), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(sshDirKey, []byte(validPEM)); err != nil {
		t.Fatal(err)
	}

	rejectedCases := map[string]string{
		"outside_existing_valid_key": outsideKey,
		"outside_nonexistent_file":   filepath.Join(outsideDir, "does_not_exist"),
		"traversal_path":             secDir + "/../outside_id",
		"symlink_inside":             symToAllowed,
		"symlink_outside":            symToOutside,
		"non_pem_inside":             nonPEM,
		"missing_inside":             filepath.Join(secDir, "missing_id"),
		"reserved_openwrt_id":        reservedOpenWrt,
		"reserved_asus_id":           reservedASUS,
		"forbidden_remote_access":    raKey,
		"forbidden_ssh_subdir":       sshDirKey,
		"relative_path":              "custom_id",
	}

	var firstErrMsg string
	for name, path := range rejectedCases {
		t.Run("openwrt_"+name, func(t *testing.T) {
			_, _, _, err := ReadAndValidateOpenWrtKeyPath(path, secDir)
			if err == nil {
				t.Fatalf("expected OpenWrt key path %q (%s) to be rejected", path, name)
			}
			if firstErrMsg == "" {
				firstErrMsg = err.Error()
			} else if err.Error() != firstErrMsg {
				t.Fatalf("error oracle detected for %s: got %q, want uniform %q", name, err.Error(), firstErrMsg)
			}
		})
		t.Run("asus_"+name, func(t *testing.T) {
			_, _, _, err := ReadAndValidateASUSKeyPath(path, secDir)
			if err == nil {
				t.Fatalf("expected ASUS key path %q (%s) to be rejected", path, name)
			}
			if err.Error() != firstErrMsg {
				t.Fatalf("error oracle detected for ASUS %s: got %q, want uniform %q", name, err.Error(), firstErrMsg)
			}
		})
	}
}
