package devices

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func generateASUSTestKey(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test-asus", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "test-asus")
	}
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), sshPub
}

func generateASUSTestHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type mockASUSOpts struct {
	user        string
	pubKey      ssh.PublicKey
	password    string
	hostSigners []ssh.Signer
	output      string
	delay       time.Duration
	onExec      func(cmd string) string
}

type mockASUSServer struct {
	listenAddr  string
	calls       atomic.Int32
	mu          sync.Mutex
	hostSigners []ssh.Signer
}

func (s *mockASUSServer) dialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, s.listenAddr)
}

func startMockASUSSH(t *testing.T, opts mockASUSOpts) *mockASUSServer {
	t.Helper()
	if opts.user == "" {
		opts.user = "admin"
	}
	signers := opts.hostSigners
	if len(signers) == 0 {
		signers = []ssh.Signer{generateASUSTestHostSigner(t)}
	}
	srv := &mockASUSServer{hostSigners: append([]ssh.Signer(nil), signers...)}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.listenAddr = ln.Addr().String()
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.calls.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				cfg := &ssh.ServerConfig{}
				if opts.pubKey != nil {
					cfg.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
						if meta.User() == opts.user && bytes.Equal(key.Marshal(), opts.pubKey.Marshal()) {
							return nil, nil
						}
						return nil, fmt.Errorf("bad key")
					}
				}
				if opts.password != "" {
					cfg.PasswordCallback = func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
						if meta.User() == opts.user && string(pass) == opts.password {
							return nil, nil
						}
						return nil, fmt.Errorf("bad password")
					}
				}
				srv.mu.Lock()
				for _, hs := range srv.hostSigners {
					cfg.AddHostKey(hs)
				}
				srv.mu.Unlock()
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
						var payload struct{ Command string }
						_ = ssh.Unmarshal(req.Payload, &payload)
						_ = req.Reply(true, nil)
						if opts.delay > 0 {
							time.Sleep(opts.delay)
						}
						out := opts.output
						if opts.onExec != nil {
							out = opts.onExec(payload.Command)
						}
						_, _ = io.WriteString(channel, out)
						_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						channel.Close()
						return
					}
				}
			}(conn)
		}
	}()
	return srv
}

const fullASUSFixture = "__PG_ASUS_BEGIN__\n" +
	"__PG_ASUS_LEASES__\n__PG_ASUS_PRESENT__\n" +
	"__PG_ASUS_LEASE_FILE__:/var/lib/misc/dnsmasq.leases\n" +
	"1735200000 aa:bb:cc:dd:ee:11 10.0.0.211 * *\n" +
	"1735200000 aa:bb:cc:dd:ee:12 10.0.0.120 AppleTV 01:aa:bb:cc:dd:ee:12\n" +
	"1735200000 aa:bb:cc:dd:ee:13 10.0.0.130 fnOS *\n" +
	"1735200000 aa:bb:cc:dd:ee:14 10.0.0.140 * *\n" +
	"1735200000 aa:bb:cc:dd:ee:15 10.0.0.150 reused-old *\n" +
	"1735200000 aa:bb:cc:dd:ee:16 10.0.0.160 * *\n" +
	"__PG_ASUS_LEASE_FILE__:/var/lib/misc/dnsmasq-1.leases\n" +
	"1735200000 aa:bb:cc:dd:ee:17 172.28.10.25 IoT-Sensor *\n" +
	"__PG_ASUS_ARP__\n__PG_ASUS_PRESENT__\n" +
	"IP address HW type Flags HW address Mask Device\n" +
	"10.0.0.211 0x1 0x2 aa:bb:cc:dd:ee:11 * br0\n" +
	"10.0.0.120 0x1 0x2 aa:bb:cc:dd:ee:12 * br0\n" +
	"10.0.0.130 0x1 0x0 aa:bb:cc:dd:ee:13 * br0\n" +
	"10.0.0.140 0x1 0x2 aa:bb:cc:dd:ee:14 * br0\n" +
	"10.0.0.150 0x1 0x2 aa:bb:cc:dd:ee:99 * br0\n" +
	"10.0.0.160 0x1 0x2 aa:bb:cc:dd:ee:16 * br0\n" +
	"172.28.10.25 0x1 0x2 aa:bb:cc:dd:ee:17 * br52\n" +
	"__PG_ASUS_CLIENTLIST__\n__PG_ASUS_PRESENT__\n" +
	`{"B0:82:E2:B6:EA:18":{"5G":{"AA:BB:CC:DD:EE:12":{"rssi":-45}},"wired_mac":{"AA:BB:CC:DD:EE:11":{"ip":"10.0.0.211"}}}}` + "\n" +
	"__PG_ASUS_WIREDLIST__\n__PG_ASUS_PRESENT__\n" +
	`{"B0:82:E2:B6:EA:18":{"AA:BB:CC:DD:EE:11":{"ip":"10.0.0.211"}}}` + "\n" +
	"__PG_ASUS_ALLWLIST__\n__PG_ASUS_PRESENT__\n" +
	`{"B0:82:E2:B6:EA:18":{"5G":{"AA:BB:CC:DD:EE:12":{"ifname":"wl1","band":"5G","sdn_idx":0},"AA:BB:CC:DD:EE:17":{"ifname":"wl0.1","band":"2G","sdn_idx":1}}}}` + "\n" +
	"__PG_ASUS_NMP__\n__PG_ASUS_PRESENT__\n" +
	`{"AA:BB:CC:DD:EE:11":{"mac":"AA:BB:CC:DD:EE:11","name":"Sony","nickName":"","vendor":"Sony Interactive Entertainment","wireless":"0"},` +
	`"AA:BB:CC:DD:EE:12":{"mac":"AA:BB:CC:DD:EE:12","name":"AppleTV","nickName":"","vendor":"Apple, Inc.","wireless":"1"},` +
	`"AA:BB:CC:DD:EE:14":{"mac":"AA:BB:CC:DD:EE:14","name":"EliteGroup Computer Systems Co.","nickName":"","vendor":"EliteGroup Computer Systems Co., Ltd.","wireless":"0"},` +
	`"AA:BB:CC:DD:EE:15":{"mac":"AA:BB:CC:DD:EE:15","name":"OldDevice","nickName":"OldAlias","vendor":"OldVendor","wireless":"0"},` +
	`"AA:BB:CC:DD:EE:16":{"mac":"AA:BB:CC:DD:EE:16","name":"Switch","nickName":"","vendor":"Nintendo","wireless":"1"},` +
	`"AA:BB:CC:DD:EE:17":{"mac":"AA:BB:CC:DD:EE:17","name":"Sensor","nickName":"","vendor":"Espressif","wireless":"1","sdn_idx":1},` +
	`"AA:BB:CC:DD:EE:88":{"mac":"AA:BB:CC:DD:EE:88","name":"GhostNoIP","nickName":"Ghost","vendor":"GhostCorp"}}` + "\n" +
	"__PG_ASUS_NVRAM__\n__PG_ASUS_PRESENT__\n" +
	"__PG_ASUS_KV__:model\nRT-AX86U_PRO\n" +
	"__PG_ASUS_KV__:lan_ipaddr\n10.0.0.1\n" +
	"__PG_ASUS_KV__:lan_hwaddr\nB0:82:E2:B6:EA:18\n" +
	"__PG_ASUS_KV__:custom_clientlist\n<客厅%20PS5&amp;HDR>AA:BB:CC:DD:EE:11>0>0>><MacMini>AA:BB:CC:DD:EE:99>0>0>>\n" +
	"__PG_ASUS_KV__:dhcp_staticlist\n<AA:BB:CC:DD:EE:11>10.0.0.211>8.8.8.8>PS5<AA:BB:CC:DD:EE:13>10.0.0.130>fnOS\n" +
	"__PG_ASUS_KV__:sdn_rl\n<1>Guest>1>0>0>0>0>0>0>IoT-Net\n" +
	"__PG_ASUS_KV__:wl0_ssid\nHome-2G\n" +
	"__PG_ASUS_KV__:wl1_ssid\nHome-5G\n" +
	"__PG_ASUS_END__\n"

func TestParseASUSEndpoint(t *testing.T) {
	cases := []struct {
		host    string
		port    int
		user    string
		wantH   string
		wantP   int
		wantU   string
		wantErr bool
	}{
		{"10.0.0.1", 0, "", "10.0.0.1", 22, "admin", false},
		{"10.0.0.1:2222", 0, "asusadmin", "10.0.0.1", 2222, "asusadmin", false},
		{"[fd00::1]:2200", 0, "admin", "fd00::1", 2200, "admin", false},
		{"router.asus.com", 22, "admin", "router.asus.com", 22, "admin", false},
		{"127.0.0.1", 22, "admin", "", 0, "", true},
		{"169.254.169.254", 22, "admin", "", 0, "", true},
		{"0.0.0.0", 22, "admin", "", 0, "", true},
		{"10.0.0.1", 70000, "admin", "", 0, "", true},
		{"", 22, "admin", "", 0, "", true},
	}
	for _, tc := range cases {
		h, p, u, err := ParseASUSEndpoint(tc.host, tc.port, tc.user)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseASUSEndpoint(%q,%d,%q) err=%v wantErr=%v", tc.host, tc.port, tc.user, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && (h != tc.wantH || p != tc.wantP || u != tc.wantU) {
			t.Errorf("got (%q,%d,%q) want (%q,%d,%q)", h, p, u, tc.wantH, tc.wantP, tc.wantU)
		}
	}
}

func TestASUSMultiSourceParserAndEdgeCases(t *testing.T) {
	if strings.Contains(asusCollectCmd, "command -v") {
		t.Fatalf("asusCollectCmd must not rely on 'command -v' (missing in ASUSWRT BusyBox sh)")
	}
	u := ASUS{Host: "10.0.0.1"}
	clients, sources, model, err := u.parseCollectOutput(fullASUSFixture)
	if err != nil {
		t.Fatalf("parseCollectOutput failed: %v", err)
	}
	if model != "RT-AX86U_PRO" {
		t.Fatalf("model = %q, want RT-AX86U_PRO", model)
	}
	for _, k := range []string{"dhcp_leases", "arp", "clientlist", "wiredclientlist", "allwclientlist", "nmp_cl_json", "nvram"} {
		if sources[k] != true {
			t.Errorf("expected source %s = true, got %+v", k, sources)
		}
	}

	// Router self-entry
	self := clients["10.0.0.1"]
	if self == nil || self["name"] != "RT-AX86U_PRO" || self["online"] != true || self["wired"] != true || self["vendor"] != "ASUSTek" {
		t.Fatalf("unexpected router self-entry: %+v", self)
	}

	// 4-field dhcp_staticlist + custom_clientlist HTML/URL unescaping + wiredlist / wired_mac
	ps5 := clients["10.0.0.211"]
	if ps5 == nil || ps5["name"] != "客厅 PS5&HDR" || ps5["hostname"] != "PS5" || ps5["wired"] != true || ps5["online"] != true || ps5["source"] != "asus-wired" {
		t.Fatalf("unexpected PS5 entry: %+v", ps5)
	}

	// AppleTV preserved (NOT filtered as OUI fallback) + wireless + SSID
	atv := clients["10.0.0.120"]
	if atv == nil || atv["name"] != "AppleTV" || atv["wired"] != false || atv["network"] != "Home-5G" {
		t.Fatalf("unexpected AppleTV entry: %+v", atv)
	}

	// 3-field dhcp_staticlist + ARP flag 0x0 (incomplete => offline unless seen online elsewhere)
	fnos := clients["10.0.0.130"]
	if fnos == nil || fnos["name"] != "fnOS" || fnos["online"] != false {
		t.Fatalf("unexpected fnOS entry: %+v", fnos)
	}

	// OUI fallback name truncated from vendor MUST be suppressed
	oui := clients["10.0.0.140"]
	if oui == nil || oui["name"] != "" || oui["vendor"] != "EliteGroup Computer Systems Co., Ltd." {
		t.Fatalf("expected OUI fallback name to be suppressed while keeping vendor, got %+v", oui)
	}

	// IP reuse across mismatched MAC: ARP entry (:99) wins, old lease/NMP (:15) MUST NOT bleed in
	reused := clients["10.0.0.150"]
	if reused == nil || reused["mac"] != "aa:bb:cc:dd:ee:99" || reused["name"] != "MacMini" || reused["vendor"] != nil {
		t.Fatalf("cross-MAC bleed detected on reused IP 10.0.0.150: %+v", reused)
	}

	// NMP name kept when distinct from vendor (e.g., Switch / Nintendo)
	sw := clients["10.0.0.160"]
	if sw == nil || sw["name"] != "Switch" || sw["vendor"] != "Nintendo" {
		t.Fatalf("unexpected Switch entry: %+v", sw)
	}

	// SDN lease file dnsmasq-1.leases (172.28.10.x allowed)
	iot := clients["172.28.10.25"]
	if iot == nil || iot["name"] != "IoT-Sensor" || iot["wired"] != false || iot["online"] != true {
		t.Fatalf("unexpected SDN IoT entry: %+v", iot)
	}

	// nmp_cl_json.js entry without IP MUST NEVER create a row
	for ip, c := range clients {
		if c["mac"] == "aa:bb:cc:dd:ee:88" || c["name"] == "Ghost" {
			t.Fatalf("nmp_cl_json entry without IP leaked into clients[%q]=%+v", ip, c)
		}
	}
}

func TestASUSProbeSSHAuthTOFUMismatchRetrustAndPartialSources(t *testing.T) {
	privPEM, pubKey := generateASUSTestKey(t, "")
	signer1 := generateASUSTestHostSigner(t)
	signer2 := generateASUSTestHostSigner(t)
	fp1 := ssh.FingerprintSHA256(signer1.PublicKey())
	fp2 := ssh.FingerprintSHA256(signer2.PublicKey())

	srv := startMockASUSSH(t, mockASUSOpts{
		user:        "asusadmin",
		pubKey:      pubKey,
		password:    "ASUSSecretPass!",
		hostSigners: []ssh.Signer{signer1},
		onExec: func(cmd string) string {
			if !strings.Contains(cmd, "__PG_ASUS_BEGIN__") {
				t.Errorf("unexpected SSH command: %s", cmd)
			}
			return fullASUSFixture
		},
	})

	secDir := t.TempDir()
	khPath := filepath.Join(secDir, "asus_known_hosts")
	as := ASUS{
		Host:           "10.0.0.1",
		Port:           22,
		Username:       "asusadmin",
		AuthMode:       ASUSAuthModeKey,
		KeySource:      ASUSKeySourcePasted,
		PrivateKey:     privPEM,
		SecretsDir:     secDir,
		KnownHostsPath: khPath,
		DialContext:    srv.dialContext,
	}

	// 1. First probe with TrustUnknown=true records TOFU host key
	res, err := as.Probe(context.Background(), ASUSProbeOptions{TrustUnknown: true})
	if err != nil {
		t.Fatalf("initial key probe failed: %v", err)
	}
	if !res.HostKeySaved || res.HostKeyFingerprint != fp1 || res.RouterModel != "RT-AX86U_PRO" || len(res.SampleDevices) != 5 {
		t.Fatalf("unexpected probe result: %+v", res)
	}
	if res.OnlineCount == 0 || res.NamedCount == 0 {
		t.Fatalf("expected non-zero online/named counts: %+v", res)
	}

	// 2. Password auth succeeds against same pinned host key
	asPass := as
	asPass.AuthMode = ASUSAuthModePassword
	asPass.PrivateKey = ""
	asPass.Password = "ASUSSecretPass!"
	if _, err := asPass.Probe(context.Background(), ASUSProbeOptions{TrustUnknown: false}); err != nil {
		t.Fatalf("password probe failed: %v", err)
	}

	// 3. Rotate host key -> probe refuses mismatch with old/new fingerprints
	srv.mu.Lock()
	srv.hostSigners = []ssh.Signer{signer2}
	srv.mu.Unlock()
	mismatchRes, err := as.Probe(context.Background(), ASUSProbeOptions{TrustUnknown: true})
	if err == nil || !mismatchRes.HostKeyMismatch || mismatchRes.OldHostKeyFingerprint != fp1 || mismatchRes.HostKeyFingerprint != fp2 {
		t.Fatalf("expected host key mismatch (%s -> %s), got res=%+v err=%v", fp1, fp2, mismatchRes, err)
	}

	// 4. Re-trust with wrong expected fingerprint fails
	if _, err := as.Probe(context.Background(), ASUSProbeOptions{ResetHostKey: true, ExpectedHostKeyFingerprint: "SHA256:WrongFP"}); err == nil {
		t.Fatal("expected re-trust with wrong expected fingerprint to fail")
	}

	// 5. Re-trust with exact new fingerprint succeeds and updates known_hosts
	retrustRes, err := as.Probe(context.Background(), ASUSProbeOptions{ResetHostKey: true, ExpectedHostKeyFingerprint: fp2})
	if err != nil || !retrustRes.HostKeySaved || retrustRes.HostKeyFingerprint != fp2 {
		t.Fatalf("expected re-trust to succeed: res=%+v err=%v", retrustRes, err)
	}

	// 6. Partial source output (missing nmp/clientlist/nvram) still succeeds cleanly
	partialSrv := startMockASUSSH(t, mockASUSOpts{
		user:     "admin",
		password: "p",
		output: "__PG_ASUS_BEGIN__\n__PG_ASUS_LEASES__\n__PG_ASUS_PRESENT__\n" +
			"__PG_ASUS_LEASE_FILE__:/var/lib/misc/dnsmasq.leases\n" +
			"1735200000 aa:bb:cc:dd:ee:22 10.0.0.222 Laptop *\n" +
			"__PG_ASUS_ARP__\n__PG_ASUS_CLIENTLIST__\n__PG_ASUS_WIREDLIST__\n" +
			"__PG_ASUS_ALLWLIST__\n__PG_ASUS_NMP__\n__PG_ASUS_NVRAM__\n__PG_ASUS_END__\n",
	})
	partial := ASUS{
		Host:           "10.0.0.1",
		Port:           22,
		Username:       "admin",
		AuthMode:       ASUSAuthModePassword,
		Password:       "p",
		SecretsDir:     t.TempDir(),
		KnownHostsPath: filepath.Join(t.TempDir(), "kh"),
		DialContext:    partialSrv.dialContext,
	}
	pRes, err := partial.Probe(context.Background(), ASUSProbeOptions{TrustUnknown: true})
	if err != nil || len(pRes.Clients) != 1 || pRes.SourcesPresent["dhcp_leases"] != true || pRes.SourcesPresent["nvram"] != false {
		t.Fatalf("partial source probe failed: res=%+v err=%v", pRes, err)
	}
}

func TestASUSRegistryPrecedenceCacheAndStartupSkip(t *testing.T) {
	privPEM, pubKey := generateASUSTestKey(t, "")
	srv := startMockASUSSH(t, mockASUSOpts{user: "admin", pubKey: pubKey, output: fullASUSFixture})

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(st.SecretsDir, "asus.env")
	keyPath := filepath.Join(st.SecretsDir, "asus_id")

	// Pre-seed stale cache while unconfigured: startup MUST skip it
	_ = store.WriteJSON(filepath.Join(st.DataDir, asusClientsFile), M{
		"updated_at":    "2026-12-30T00:00:00Z",
		"updated_at_ts": float64(time.Now().Unix()),
		"router_model":  "OLD-MODEL",
		"clients":       M{"10.0.0.211": M{"name": "StaleDevice"}},
	})
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, ASUSEnvPath: envPath}
	state := &api.State{PolicyStore: st, Config: cfg}
	reg := New(state)
	reg.ASUSDialContext = srv.dialContext
	if v := reg.ASUSView(); v["configured"] != false || api.Int(v["synced_count"]) != 0 {
		t.Fatalf("unconfigured startup loaded stale cache: %+v", v)
	}

	// Configure & sync
	if err := store.AtomicWriteMode(keyPath, []byte(privPEM), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteEnv(envPath, "ASUS_AUTH_MODE=key", "ASUS_HOST=10.0.0.1", "ASUS_PORT=22", "ASUS_USERNAME=admin", "ASUS_KEY_SOURCE=pasted"); err != nil {
		t.Fatal(err)
	}
	if res := reg.SyncASUS(context.Background(), true); res["ok"] != true || res["router_model"] != "RT-AX86U_PRO" {
		t.Fatalf("SyncASUS failed: %+v", res)
	}
	// Resolve precedence: asus > wireguard
	name, src := reg.Snapshot().Resolve("10.0.0.211")
	if name != "客厅 PS5&HDR" || src != "asus" {
		t.Fatalf("Resolve(10.0.0.211) = (%q, %q), want (客厅 PS5&HDR, asus)", name, src)
	}
	// OpenWrt overrides ASUS
	reg.openwrtClients["10.0.0.211"] = M{"name": "OpenWrt-Name", "mac": "aa:bb:cc:dd:ee:11"}
	if name, src := reg.Snapshot().Resolve("10.0.0.211"); name != "OpenWrt-Name" || src != "openwrt" {
		t.Fatalf("expected OpenWrt to outrank ASUS, got (%q, %q)", name, src)
	}
	delete(reg.openwrtClients, "10.0.0.211")

	// Cached second sync within 600s does not hit SSH again
	before := srv.calls.Load()
	if res := reg.SyncASUS(context.Background(), false); res["ok"] != true || res["cached"] != true || srv.calls.Load() != before {
		t.Fatalf("expected cached sync, res=%+v calls=%d/%d", res, srv.calls.Load(), before)
	}
	// ClearASUS removes disk cache and resets model
	reg.ClearASUS()
	if _, err := os.Stat(filepath.Join(st.DataDir, asusClientsFile)); !os.IsNotExist(err) {
		t.Fatalf("expected asus cache removed, err=%v", err)
	}
}

func TestASUSOutboundTargetPolicy(t *testing.T) {
	as := ASUS{
		Host:       "router.example.test",
		Port:       22,
		Username:   "admin",
		AuthMode:   ASUSAuthModePassword,
		Password:   "pw",
		SecretsDir: t.TempDir(),
		lookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
	if _, err := as.Probe(context.Background(), ASUSProbeOptions{TrustUnknown: true}); err == nil {
		t.Fatal("expected DNS resolution to 127.0.0.1 to be rejected")
	}
}
