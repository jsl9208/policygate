package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func lkgFixture(t *testing.T) Config {
	t.Helper()
	dir := t.TempDir()
	for _, key := range []string{"GATEWAY_NETWORK_MODE", "GATEWAY_PROXY_ENGINE", "GATEWAY_PBR_GW", "GATEWAY_LAN_IFACE", "GATEWAY_TRANSIT_IFACE", "GATEWAY_LAN_SUBNET", "GATEWAY_LAN_IP", "GATEWAY_TUN_IFACE", "PBR_PEER_IP"} {
		t.Setenv(key, "")
	}
	t.Setenv("GATEWAY_CONFIG_PATH", filepath.Join(dir, "config.json"))
	t.Setenv("GATEWAY_CTL_TOKEN", "private-control-value")
	t.Setenv("ADMIN_TOKEN", "private-admin-value")
	c := LoadConfig()
	if c.LKGEnvFallback {
		t.Fatal("fallback on first boot")
	}
	c.PBRGW, c.TransitIface, c.LANIface = "198.51.100.1", "eth1", "eth0"
	c.LANIP, c.LANSubnet = "192.0.2.2", "192.0.2.0/24"
	if err := c.saveLKGEnv(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLKGEnvWhitelistAndWriteGuards(t *testing.T) {
	c := lkgFixture(t)
	path := c.LKGEnvPath()
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 || filepath.Base(path) != "lkg-env.json" {
		t.Fatal(st, err)
	}
	raw, err := os.ReadFile(path)
	var doc map[string]any
	if err != nil || json.Unmarshal(raw, &doc) != nil || len(doc) != 9 || strings.Contains(string(raw), "private-") {
		t.Fatal(string(raw), err)
	}
	for _, key := range []string{"schema_version", "saved_at", "GATEWAY_NETWORK_MODE", "GATEWAY_PROXY_ENGINE", "GATEWAY_PBR_GW", "GATEWAY_LAN_IFACE", "GATEWAY_TRANSIT_IFACE", "GATEWAY_LAN_SUBNET", "GATEWAY_LAN_IP"} {
		if doc[key] == nil {
			t.Fatal(key)
		}
	}
	for _, mode := range []string{"none", "side_router"} {
		c.NetworkMode = mode
		c.LKGEnvFallback = mode == "side_router"
		if err := c.saveLKGEnv(); err != nil {
			t.Fatal(err)
		}
		if next, _ := os.ReadFile(path); string(next) != string(raw) {
			t.Fatal("production LKG overwritten")
		}
	}
}

func TestLKGEnvModes(t *testing.T) {
	c := lkgFixture(t)
	if got := LoadConfig(); !got.LKGEnvFallback || got.LKGEnvSavedAt == "" || got.NetworkMode != "pbr_return" || slices.Contains(got.LKGEnvMissingFields, "GATEWAY_TUN_IFACE") || len(got.LKGEnvMissingFields) != 7 {
		t.Fatal(got.LKGEnvMissingFields)
	}
	t.Setenv("GATEWAY_NETWORK_MODE", "pbr_return")
	t.Setenv("GATEWAY_PBR_GW", "198.51.100.8")
	t.Setenv("GATEWAY_LAN_IP", "192.0.2.9")
	t.Setenv("GATEWAY_LAN_IFACE", "auto")
	got := LoadConfig()
	if !got.LKGEnvFallback || got.PBRGW != "198.51.100.8" || got.LANIP != "192.0.2.9" || got.LANIface != "auto" || got.TransitIface != "eth1" || got.lkgEnvOverrides["PBR_PEER_IP"] != "" {
		t.Fatal(got.lkgEnvOverrides)
	}
	t.Setenv("GATEWAY_TRANSIT_IFACE", "eth2")
	if LoadConfig().LKGEnvFallback {
		t.Fatal("complete PBR config triggered fallback")
	}
	for _, mode := range []string{"none", "side_router"} {
		t.Setenv("GATEWAY_NETWORK_MODE", mode)
		t.Setenv("GATEWAY_LAN_IFACE", "")
		if LoadConfig().LKGEnvFallback {
			t.Fatal(mode)
		}
	}
	c.NetworkMode, c.ProxyEngine, c.TunIface = "side_router", "tun", "tun9"
	if err := c.saveLKGEnv(); err != nil {
		t.Fatal(err)
	}
	got = LoadConfig()
	if !slices.Equal(got.LKGEnvMissingFields, []string{"GATEWAY_LAN_IFACE", "GATEWAY_LAN_SUBNET"}) || got.LANIP != "192.0.2.9" || got.ProxyEngine != "tproxy" || got.LANIface != "eth0" {
		t.Fatal(got.lkgEnvOverrides)
	}
	t.Setenv("GATEWAY_LAN_IFACE", "auto")
	if LoadConfig().LKGEnvFallback {
		t.Fatal("explicit auto overwritten")
	}
	t.Setenv("GATEWAY_NETWORK_MODE", "")
	if got := LoadConfig(); got.NetworkMode != "side_router" || got.ProxyEngine != "tun" || got.TunIface != "tun9" || got.LANIface != "auto" {
		t.Fatal(got.lkgEnvOverrides)
	}
}

func TestLKGEnvNormalizedPBRFallback(t *testing.T) {
	c := lkgFixture(t)
	// Older tproxy snapshots also persisted the default TUN interface.
	raw, err := os.ReadFile(c.LKGEnvPath())
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, c.LKGEnvPath(), strings.Replace(string(raw), "{", `{"GATEWAY_TUN_IFACE":"tun0",`, 1), 0600)
	t.Setenv("GATEWAY_NETWORK_MODE", "  PBR_RETURN  ")
	t.Setenv("GATEWAY_PBR_GW", " ")
	t.Setenv("GATEWAY_TRANSIT_IFACE", "	")
	t.Setenv("PBR_PEER_IP", " ")
	got := LoadConfig()
	if !got.LKGEnvFallback || got.NetworkMode != "pbr_return" || got.PBRGW != c.PBRGW || got.TransitIface != c.TransitIface ||
		got.lkgEnvOverrides["PBR_PEER_IP"] != c.PBRGW || slices.Contains(got.LKGEnvMissingFields, "GATEWAY_TUN_IFACE") {
		t.Fatal(got.lkgEnvOverrides)
	}
}

func TestLKGEnvInvalidSnapshot(t *testing.T) {
	c := lkgFixture(t)
	path := c.LKGEnvPath()
	raw, _ := os.ReadFile(path)
	for _, bad := range []string{"{", strings.Replace(string(raw), "eth1", "eth1; echo bad", 1), strings.Replace(string(raw), c.LANIP, "invalid", 1), strings.Replace(string(raw), c.NetworkMode, "none", 1), strings.Replace(string(raw), `"schema_version":1`, `"schema_version":2`, 1)} {
		writeTestFile(t, path, bad, 0600)
		if LoadConfig().LKGEnvFallback {
			t.Fatal("invalid LKG accepted", bad)
		}
	}
	c.PBRGW, c.TransitIface = "", ""
	if err := c.saveLKGEnv(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_NETWORK_MODE", "pbr_return")
	if LoadConfig().LKGEnvFallback {
		t.Fatal("could not fill required field")
	}
}

func TestLKGEnvHookAndProbes(t *testing.T) {
	c := lkgFixture(t)
	// networkTopology requires private RFC 1918 addresses; use the isolated test subnet allowed by hygiene.py.
	c.PBRGW, c.LANIP, c.LANSubnet = "172.28.90.1", "172.28.10.2", "172.28.10.0/24"
	if err := c.saveLKGEnv(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_NETWORK_MODE", "pbr_return")
	t.Setenv("GATEWAY_TRANSIT_IFACE", "eth3")
	dir := filepath.Dir(c.ConfigPath)
	hook := filepath.Join(dir, "hook")
	writeTestFile(t, hook, `#!/bin/sh
test "$GATEWAY_PBR_GW" = "172.28.90.1" && test "$PBR_PEER_IP" = "$EXPECT_PEER" && test "$GATEWAY_TRANSIT_IFACE" = "eth3" && test "$GATEWAY_LAN_IP" = "172.28.10.2"
`, 0700)
	for _, peer := range []string{"", "172.28.90.9"} {
		t.Setenv("PBR_PEER_IP", peer)
		expected := peer
		if expected == "" {
			expected = c.PBRGW
		}
		t.Setenv("EXPECT_PEER", expected)
		cfg := LoadConfig()
		logs := NewLogBuffer(10)
		s := NewSupervisor(cfg, logs, NewDataplaneHook(hook, logs))
		defer s.cancel()
		if err := s.dataplane.Run(context.Background(), "apply"); err != nil {
			t.Fatal(err)
		}
		if os.Getenv("GATEWAY_PBR_GW") != "" || os.Getenv("PBR_PEER_IP") != peer {
			t.Fatal("parent environment changed")
		}
		n := networkTopology(cfg)
		if !strings.Contains(pbrPolicy(cfg).route, c.PBRGW) || n.PBRGW != c.PBRGW || n.LANIP != c.LANIP || n.LANSubnet != c.LANSubnet {
			t.Fatal(n)
		}
	}
}

func TestLKGEnvHealthyStartup(t *testing.T) {
	c := escapeConfig(t)
	c.LANIface = "eth1"
	c.LANIP = "203.0.113.8"
	if err := c.saveLKGEnv(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(c.LKGEnvPath())
	t.Setenv("GATEWAY_NETWORK_MODE", "side_router")
	t.Setenv("GATEWAY_LAN_IFACE", "")
	t.Setenv("GATEWAY_LAN_IP", "203.0.113.9")
	c.LANIface, c.LANIP = "", "203.0.113.9"
	c.applyLKGEnvFallback()
	s := escapeServer(t, c)
	for _, path := range []string{"/v1/info", "/v1/status", "/v1/healthz", "/v1/readyz"} {
		body := escapeRequest(t, s, path, "", 200)
		if body["lkg_env_fallback"] != true || body["escape_hatch"] != false || body["lkg_env_saved_at"] != c.LKGEnvSavedAt || body["lkg_env_missing_fields"].([]any)[0] != "GATEWAY_LAN_IFACE" {
			t.Fatal(body)
		}
	}
	if s.haHealth(context.Background()) != haHealthy || !s.Ready(context.Background()) {
		t.Fatal("fallback unnecessarily marked unhealthy")
	}
	if after, _ := os.ReadFile(c.LKGEnvPath()); string(after) != string(raw) {
		t.Fatal("fallback altered saved environment")
	}
}
