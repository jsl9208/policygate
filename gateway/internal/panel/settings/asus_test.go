package settings

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/traffic"
)

func startSettingsMockASUSSH(t *testing.T, pubKey ssh.PublicKey, pass string) (func(ctx context.Context, network, addr string) (net.Conn, error), func() string, string) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	initialFP := ssh.FingerprintSHA256(hostSigner.PublicKey())
	var mu sync.Mutex
	curSigner := hostSigner

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	fixture := "__PG_ASUS_BEGIN__\n__PG_ASUS_LEASES__\n__PG_ASUS_PRESENT__\n" +
		"__PG_ASUS_LEASE_FILE__:/var/lib/misc/dnsmasq.leases\n" +
		"1735200000 aa:bb:cc:dd:ee:01 10.0.0.211 PS5 *\n" +
		"__PG_ASUS_ARP__\n__PG_ASUS_PRESENT__\n" +
		"IP address HW type Flags HW address Mask Device\n" +
		"10.0.0.211 0x1 0x2 aa:bb:cc:dd:ee:01 * br0\n" +
		"__PG_ASUS_CLIENTLIST__\n__PG_ASUS_WIREDLIST__\n__PG_ASUS_ALLWLIST__\n__PG_ASUS_NMP__\n" +
		"__PG_ASUS_NVRAM__\n__PG_ASUS_PRESENT__\n" +
		"__PG_ASUS_KV__:model\nRT-AX86U_PRO\n" +
		"__PG_ASUS_KV__:lan_ipaddr\n10.0.0.1\n" +
		"__PG_ASUS_KV__:lan_hwaddr\nB0:82:E2:B6:EA:18\n" +
		"__PG_ASUS_END__\n"

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				cfg := &ssh.ServerConfig{
					PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
						if meta.User() == "admin" && pubKey != nil && bytes.Equal(key.Marshal(), pubKey.Marshal()) {
							return nil, nil
						}
						return nil, fmt.Errorf("bad key")
					},
					PasswordCallback: func(meta ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
						if meta.User() == "admin" && pass != "" && string(p) == pass {
							return nil, nil
						}
						return nil, fmt.Errorf("bad password")
					},
				}
				mu.Lock()
				cfg.AddHostKey(curSigner)
				mu.Unlock()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					channel, creqs, err := ch.Accept()
					if err != nil {
						return
					}
					for req := range creqs {
						if req.Type != "exec" {
							_ = req.Reply(false, nil)
							continue
						}
						_ = req.Reply(true, nil)
						_, _ = io.WriteString(channel, fixture)
						_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						channel.Close()
						return
					}
				}
			}(conn)
		}
	}()

	listenAddr := ln.Addr().String()
	dialFn := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, listenAddr)
	}
	rotateHostKey := func() string {
		_, nextPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		nextSigner, err := ssh.NewSignerFromKey(nextPriv)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		curSigner = nextSigner
		mu.Unlock()
		return ssh.FingerprintSHA256(nextSigner.PublicKey())
	}
	return dialFn, rotateHostKey, initialFP
}

func TestASUSSettingsLifecycleSecurityAndSyncRoute(t *testing.T) {
	const secretPass = "ASUSSecret!2026"
	const sshHost = "10.0.0.1"
	const sshPort = 22
	privPEM, pubKey, keyFP := genSettingsTestKey(t)
	dialFn, rotateHostKey, initialHostFP := startSettingsMockASUSSH(t, pubKey, secretPass)

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	asEnvPath := filepath.Join(st.SecretsDir, "asus.env")
	asKeyPath := filepath.Join(st.SecretsDir, "asus_id")
	cfg := config.Settings{
		DataDir:        st.DataDir,
		SecretsDir:     st.SecretsDir,
		UnifiEnvPath:   filepath.Join(st.SecretsDir, "unifi.env"),
		IkuaiEnvPath:   filepath.Join(st.SecretsDir, "ikuai.env"),
		OpenWrtEnvPath: filepath.Join(st.SecretsDir, "openwrt.env"),
		ASUSEnvPath:    asEnvPath,
		AGHEnvPath:     filepath.Join(st.SecretsDir, "agh.env"),
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := devices.New(state)
	reg.ASUSDialContext = dialFn
	svc := &Service{Manager: &gwdriver.Manager{State: state}, Devices: reg, asusDialContext: dialFn}

	collector, err := traffic.New(state, reg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()

	mux := http.NewServeMux()
	svc.Register(mux)
	collector.Register(mux)

	doReq := func(method, path string, body any) (*httptest.ResponseRecorder, api.M) {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out api.M
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}

	// 1. Initial unconfigured defaults to key mode + admin user + port 22
	rec, view := doReq("GET", "/api/settings/asus", nil)
	if rec.Code != 200 || view["configured"] != false || view["auth_mode"] != "key" || api.Int(view["port"]) != 22 || view["username"] != "admin" || view["key_source"] != "pasted" {
		t.Fatalf("unexpected initial asus view: code=%d body=%+v", rec.Code, view)
	}

	// 2. Draft test succeeds, reports model + online count + sample devices + TOFU saved
	rec, testRes := doReq("POST", "/api/settings/asus/test", api.M{
		"auth_mode":   "key",
		"host":        sshHost,
		"port":        sshPort,
		"username":    "admin",
		"key_source":  "pasted",
		"private_key": privPEM,
	})
	if rec.Code != 200 || testRes["ok"] != true || testRes["router_model"] != "RT-AX86U_PRO" || api.Int(testRes["device_count"]) != 2 || api.Int(testRes["online_count"]) != 2 || testRes["host_key_saved"] != true {
		t.Fatalf("draft key test failed: code=%d body=%+v", rec.Code, testRes)
	}

	// 3. Save key mode, verify 0600, no key echo, fingerprint & redaction
	rec, view = doReq("PUT", "/api/settings/asus", api.M{
		"auth_mode":   "key",
		"host":        sshHost,
		"port":        sshPort,
		"username":    "admin",
		"key_source":  "pasted",
		"private_key": privPEM,
	})
	if rec.Code != 200 || view["configured"] != true || view["has_private_key"] != true || view["key_fingerprint"] != keyFP || view["has_password"] != false {
		t.Fatalf("save key mode failed: code=%d body=%+v", rec.Code, view)
	}
	if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatal("PUT response leaked private key")
	}
	if fi, err := os.Stat(asKeyPath); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 asus_id, err=%v mode=%v", err, fi.Mode())
	}
	if svc.Features()["asus_configured"] != true {
		t.Fatal("expected Features().asus_configured == true")
	}

	// 4. Sync route populates devices registry and view shows router_model
	rec, syncRes := doReq("POST", "/api/traffic/devices/sync-asus", nil)
	if rec.Code != 200 || syncRes["ok"] != true || syncRes["router_model"] != "RT-AX86U_PRO" || api.Int(syncRes["synced_count"]) != 2 {
		t.Fatalf("sync-asus failed: code=%d body=%+v", rec.Code, syncRes)
	}

	// 5. Switch to password mode cleans up stale asus_id
	rec, view = doReq("PUT", "/api/settings/asus", api.M{
		"auth_mode": "password",
		"host":      sshHost,
		"port":      sshPort,
		"username":  "admin",
		"password":  secretPass,
	})
	if rec.Code != 200 || view["auth_mode"] != "password" || view["has_password"] != true || view["has_private_key"] != false {
		t.Fatalf("switch to password mode failed: code=%d body=%+v", rec.Code, view)
	}
	if _, err := os.Stat(asKeyPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale asus_id removed on switch to password, err=%v", err)
	}
	if strings.Contains(rec.Body.String(), secretPass) {
		t.Fatal("PUT response leaked password")
	}

	// 6. Reject reserved key path (SECRETS_DIR/asus_id)
	rec, _ = doReq("PUT", "/api/settings/asus", api.M{
		"auth_mode":  "key",
		"host":       sshHost,
		"port":       sshPort,
		"username":   "admin",
		"key_source": "path",
		"key_path":   asKeyPath,
	})
	if rec.Code < 400 {
		t.Fatalf("expected reserved key_path rejection, got code=%d", rec.Code)
	}

	// 7. Host key rotation -> mismatch -> explicit re-trust with expected fingerprint
	newFP := rotateHostKey()
	rec, mismatch := doReq("POST", "/api/settings/asus/test", api.M{
		"auth_mode":          "password",
		"host":               sshHost,
		"port":               sshPort,
		"username":           "admin",
		"use_saved_password": true,
	})
	if rec.Code != 200 || mismatch["ok"] != false || mismatch["host_key_mismatch"] != true || mismatch["old_host_key_fingerprint"] != initialHostFP || mismatch["host_key_fingerprint"] != newFP {
		t.Fatalf("expected host key mismatch, code=%d body=%+v", rec.Code, mismatch)
	}
	rec, retrusted := doReq("POST", "/api/settings/asus/test", api.M{
		"auth_mode":                     "password",
		"host":                          sshHost,
		"port":                          sshPort,
		"username":                      "admin",
		"use_saved_password":            true,
		"reset_host_key":                true,
		"expected_host_key_fingerprint": newFP,
	})
	if rec.Code != 200 || retrusted["ok"] != true || retrusted["host_key_saved"] != true {
		t.Fatalf("expected explicit re-trust success, code=%d body=%+v", rec.Code, retrusted)
	}

	// 8. DELETE suppresses env fallback by writing blank asus.env
	t.Setenv("ASUS_HOST", sshHost)
	t.Setenv("ASUS_PASSWORD", secretPass)
	rec, delRes := doReq("DELETE", "/api/settings/asus", nil)
	if rec.Code != 200 || delRes["ok"] != true || delRes["configured"] != false {
		t.Fatalf("delete with env fallback failed: code=%d body=%+v", rec.Code, delRes)
	}
	if _, err := os.Stat(asEnvPath); err != nil {
		t.Fatalf("expected blank suppression asus.env, err=%v", err)
	}
	if devices.LoadASUS(asEnvPath, st.SecretsDir).Configured() {
		t.Fatal("expected env fallback to remain suppressed after DELETE")
	}
}
