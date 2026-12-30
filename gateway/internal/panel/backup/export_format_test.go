package backup

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func newBackupHTTPTestEnv(t *testing.T) (*http.ServeMux, *Service, *store.PolicyStore) {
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
	svc := &Service{
		State:   state,
		Version: "2.4.1",
		Begin:   func() (func(), bool) { return func() {}, true },
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	return mux, svc, st
}

func TestExportSnapshotIndentedUnescapedHTMLAndUTF8Policy(t *testing.T) {
	mux, svc, st := newBackupHTTPTestEnv(t)

	// Write a legacy policy.yaml containing \U escapes and HTML characters (<, >, &)
	// directly to disk (simulating an upgraded host before its next edit).
	legacyDiskPolicy := strings.Join([]string{
		`# 导出快照测试`,
		`version: 1`,
		`settings:`,
		`  ruleset_download_detour: "\U0001F680 默认代理"`,
		`regions:`,
		`  list:`,
		`    - name: "\U0001F1ED\U0001F1F0 香港节点"`,
		`      filter: '(?i)(?:<HK>|a&b)'`,
		`final: "\U0001F680 默认代理"`,
		``,
	}, "\n")
	if err := os.WriteFile(filepath.Join(st.DataDir, "policy.yaml"), []byte(legacyDiskPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Verify HTTP POST /api/backup/export output format.
	req := httptest.NewRequest(http.MethodPost, "/api/backup/export", strings.NewReader(`{"include_secrets":false}`))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/backup/export failed: %d %s", rec.Code, rec.Body.String())
	}
	httpJSON := rec.Body.Bytes()

	// 2. Verify ExportSnapshot helper matches the same formatting rules.
	snapJSON, err := svc.ExportSnapshot(false)
	if err != nil {
		t.Fatalf("ExportSnapshot failed: %v", err)
	}

	for label, raw := range map[string][]byte{"http_export": httpJSON, "ExportSnapshot": snapJSON} {
		text := string(raw)
		if !strings.HasPrefix(text, "{\n  \"schema_version\": 1,") {
			t.Fatalf("%s is not 2-space indented:\n%s", label, text)
		}
		if !strings.HasSuffix(text, "\n") {
			t.Fatalf("%s missing trailing newline", label)
		}
		for _, escaped := range []string{`\u003c`, `\u003e`, `\u0026`, `\U0001F680`, `\\U0001F680`, `\U0001F1ED`, `\\U0001F1ED`} {
			if strings.Contains(text, escaped) {
				t.Fatalf("%s must not contain escaped sequence %q:\n%s", label, escaped, text)
			}
		}
		for _, expected := range []string{`🚀 默认代理`, `🇭🇰 香港节点`, `<HK>`, `a&b`} {
			if !strings.Contains(text, expected) {
				t.Fatalf("%s missing readable content %q:\n%s", label, expected, text)
			}
		}

		var bundle Bundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			t.Fatalf("%s invalid JSON: %v", label, err)
		}
		if bundle.Hash != checksum(bundle.Files) {
			t.Fatalf("%s checksum mismatch: got %s want %s", label, bundle.Hash, checksum(bundle.Files))
		}
		if strings.Contains(bundle.Files["data/policy.yaml"], `\U000`) {
			t.Fatalf("%s data/policy.yaml still contains \\U000:\n%s", label, bundle.Files["data/policy.yaml"])
		}
	}

	// 3. New formatted UTF-8 snapshot must pass preview and restore cleanly.
	prevReq := httptest.NewRequest(http.MethodPost, "/api/backup/preview", bytes.NewReader(httpJSON))
	prevRec := httptest.NewRecorder()
	mux.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview new snapshot failed: %d %s", prevRec.Code, prevRec.Body.String())
	}

	restoreBody := `{"bundle":` + string(httpJSON) + `,"restore_secrets":false,"preserve_auth":true}`
	restReq := httptest.NewRequest(http.MethodPost, "/api/backup/restore", strings.NewReader(restoreBody))
	restRec := httptest.NewRecorder()
	mux.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusOK {
		t.Fatalf("restore new snapshot failed: %d %s", restRec.Code, restRec.Body.String())
	}
	restoredPolicy, err := st.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restoredPolicy), "🚀 默认代理") || strings.Contains(string(restoredPolicy), `\U000`) {
		t.Fatalf("restored policy unexpected:\n%s", restoredPolicy)
	}
}

func TestPreviewAndRestoreBackwardCompatibleWithLegacyCompactEscapedSnapshot(t *testing.T) {
	mux, _, st := newBackupHTTPTestEnv(t)

	legacyPolicy := "version: 1\nsettings:\n  ruleset_download_detour: \"\\U0001F680 默认代理\"\nfinal: \"\\U0001F680 默认代理\"\n"
	files := map[string]string{
		"data/policy.yaml":       legacyPolicy,
		"data/dns_rewrites.json": "[]",
	}
	legacyBundle := Bundle{
		Schema:   1,
		Product:  "policygate",
		Version:  "2.4.0",
		Exported: time.Now().UTC().Truncate(time.Second),
		Secrets:  false,
		Hash:     checksum(files),
		Files:    files,
	}
	compactJSON, err := json.Marshal(legacyBundle)
	if err != nil {
		t.Fatal(err)
	}

	prevReq := httptest.NewRequest(http.MethodPost, "/api/backup/preview", bytes.NewReader(compactJSON))
	prevRec := httptest.NewRecorder()
	mux.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview legacy compact snapshot failed: %d %s", prevRec.Code, prevRec.Body.String())
	}

	restBody := `{"bundle":` + string(compactJSON) + `,"restore_secrets":false,"preserve_auth":true}`
	restReq := httptest.NewRequest(http.MethodPost, "/api/backup/restore", strings.NewReader(restBody))
	restRec := httptest.NewRecorder()
	mux.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusOK {
		t.Fatalf("restore legacy compact snapshot failed: %d %s", restRec.Code, restRec.Body.String())
	}
	got, err := st.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != legacyPolicy {
		t.Fatalf("legacy snapshot restore mismatch:\ngot:  %q\nwant: %q", string(got), legacyPolicy)
	}
}
