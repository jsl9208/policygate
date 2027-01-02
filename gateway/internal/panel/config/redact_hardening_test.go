package config

import (
	"crypto/ed25519"
	"crypto/rand"
	encpem "encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestCollectSecretsRedactsIPTVAndExternalSSHKeyPaths(t *testing.T) {
	secDir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "unit-external-key")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(encpem.EncodeToMemory(block))
	var keyBodyLine string
	for _, line := range strings.Split(strings.TrimSpace(keyPEM), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-----") && len(line) >= 16 {
			keyBodyLine = line
			break
		}
	}
	if keyBodyLine == "" {
		t.Fatal("failed to extract key body line")
	}

	extOpenWrtKey := filepath.Join(secDir, "ext_openwrt_id")
	if err := os.WriteFile(extOpenWrtKey, []byte(keyPEM), 0600); err != nil {
		t.Fatal(err)
	}
	openwrtEnv := filepath.Join(secDir, "openwrt.env")
	if err := os.WriteFile(openwrtEnv, []byte("OPENWRT_KEY_SOURCE=path\nOPENWRT_KEY_PATH="+extOpenWrtKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	const iptvURL = "https://iptvuser:iptvpass99@playlist.example.test/live.m3u?token=iptvTokSecret88"
	cfg := Settings{
		SecretsDir:     secDir,
		OpenWrtEnvPath: openwrtEnv,
		IPTVSourceURL:  iptvURL,
	}
	redact := cfg.CollectSecrets()

	sample := "fetch failed for " + iptvURL + " and token=iptvTokSecret88 and key fragment " + keyBodyLine
	out := redact(sample)
	for _, leak := range []string{"iptvpass99", "iptvTokSecret88", "playlist.example.test/live.m3u", keyBodyLine} {
		if strings.Contains(out, leak) {
			t.Fatalf("expected %q to be redacted, got %q", leak, out)
		}
	}
}
