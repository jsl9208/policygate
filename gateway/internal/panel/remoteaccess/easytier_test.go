package remoteaccess

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/store"
)

func TestEasyTierValidation(t *testing.T) {
	for _, raw := range []string{
		`{"enabled":true,"network_name":"home-mesh","peers":["tcp://relay.example.test:11010","udp://192.0.2.10:11010"],"proxy_networks":["192.0.2.5/24"]}`,
		`{"enabled":false,"network_name":"","dhcp":false,"ipv4":"198.51.100.1","dev_name":"et_home0","rpc_port":15888}`,
	} {
		c, err := ParseEasyTier([]byte(raw))
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", raw, err)
		}
		if c.Hostname != "policygate-gateway" {
			t.Fatalf("expected default hostname, got %q", c.Hostname)
		}
	}

	for _, raw := range []string{
		`{"enabled":true,"network_name":""}`,
		`{"enabled":true,"network_name":"home","dhcp":false,"ipv4":""}`,
		`{"network_name":"bad name"}`,
		`{"network_secret":"abc"}`,
		`{"network_secret":"line1\nline2"}`,
		`{"hostname":"-bad"}`,
		`{"dev_name":"1bad"}`,
		`{"rpc_port":80}`,
		`{"dhcp":false,"ipv4":"not-an-ip"}`,
		`{"peers":["http://relay.example.test:80"]}`,
		`{"peers":["tcp://user@relay.example.test:11010"]}`,
		`{"proxy_networks":["0.0.0.0/0"]}`,
		`{"proxy_networks":["bad-cidr"]}`,
		`{"listeners":["ftp://0.0.0.0:21"]}`,
		`{"unknown_field":true}`,
	} {
		if _, err := ParseEasyTier([]byte(raw)); err == nil {
			t.Fatalf("expected validation error for %s", raw)
		}
	}
}

func TestEasyTierSecretsAndHTTPHandlers(t *testing.T) {
	a := service(t)
	c := defaultEasyTier()
	c.Enabled = true
	c.NetworkName = "home-mesh"
	c.NetworkSecret = "et-panel-secret-value"
	if err := store.WriteJSON(a.path("easytier.json"), c); err != nil {
		t.Fatal(err)
	}

	public, _ := json.Marshal(c.Public())
	if strings.Contains(string(public), c.NetworkSecret) {
		t.Fatal("network_secret exposed in Public()")
	}
	if strings.Contains(a.Config.CollectSecrets()("msg "+c.NetworkSecret), c.NetworkSecret) {
		t.Fatal("network_secret not redacted by CollectSecrets()")
	}

	mux := http.NewServeMux()
	a.RegisterEasyTier(mux)

	// GET masks network_secret and reports preview.
	req := httptest.NewRequest("GET", "/api/remote-access/easytier", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET easytier status %d: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), c.NetworkSecret) {
		t.Fatal("GET response leaked plaintext network_secret")
	}
	var view M
	if err := json.Unmarshal(rr.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view["has_network_secret"] != true || view["network_secret_preview"] == "" {
		t.Fatalf("expected masked secret indicators, got %+v", view)
	}

	// PUT without same-origin header should fail CSRF check when cross-site Origin is set.
	badReq := httptest.NewRequest("PUT", "/api/remote-access/easytier", bytes.NewBufferString(`{"enabled":false}`))
	badReq.Host = "panel.example.test"
	badReq.Header.Set("Origin", "https://evil.example.test")
	badRR := httptest.NewRecorder()
	mux.ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF rejection, got %d", badRR.Code)
	}

	// PUT preserving existing secret when network_secret is omitted.
	putBody := `{"enabled":false,"network_name":"home-mesh","hostname":"gw-01","dhcp":true,"ipv4":"","peers":["tcp://relay.example.test:11010"],"proxy_networks":["192.0.2.0/24"],"dev_name":"et0","listeners":[],"enable_exit_node":false,"disable_p2p":false,"latency_first":true,"use_smoltcp":false,"multi_thread":true,"rpc_port":15888,"clear_network_secret":false}`
	putReq := httptest.NewRequest("PUT", "/api/remote-access/easytier", bytes.NewBufferString(putBody))
	putReq.Host = "panel.example.test"
	putReq.Header.Set("Origin", "http://panel.example.test")
	putRR := httptest.NewRecorder()
	mux.ServeHTTP(putRR, putReq)
	if putRR.Code != http.StatusOK {
		t.Fatalf("PUT easytier status %d: %s", putRR.Code, putRR.Body.String())
	}
	loaded, err := LoadEasyTier(a.SecretsDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.NetworkSecret != c.NetworkSecret || !loaded.LatencyFirst || loaded.Hostname != "gw-01" {
		t.Fatalf("expected secret preserved and fields updated, got %+v", loaded)
	}

	// PUT clearing secret.
	clearReq := httptest.NewRequest("PUT", "/api/remote-access/easytier", bytes.NewBufferString(`{"clear_network_secret":true}`))
	clearReq.Host = "panel.example.test"
	clearReq.Header.Set("Origin", "http://panel.example.test")
	clearRR := httptest.NewRecorder()
	mux.ServeHTTP(clearRR, clearReq)
	if clearRR.Code != http.StatusOK {
		t.Fatalf("PUT clear secret status %d: %s", clearRR.Code, clearRR.Body.String())
	}
	loaded, err = LoadEasyTier(a.SecretsDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.NetworkSecret != "" {
		t.Fatalf("expected cleared network_secret, got %q", loaded.NetworkSecret)
	}
}
