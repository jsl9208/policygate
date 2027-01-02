package gateway

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

// Deliberately independent of Config. Only these eight topology variables may
// cross the persistent volume boundary.
type LKGEnvSnapshot struct {
	SchemaVersion int    `json:"schema_version"`
	SavedAt       string `json:"saved_at"`
	NetworkMode   string `json:"GATEWAY_NETWORK_MODE"`
	ProxyEngine   string `json:"GATEWAY_PROXY_ENGINE"`
	PBRGW         string `json:"GATEWAY_PBR_GW,omitempty"`
	LANIface      string `json:"GATEWAY_LAN_IFACE,omitempty"`
	TransitIface  string `json:"GATEWAY_TRANSIT_IFACE,omitempty"`
	LANSubnet     string `json:"GATEWAY_LAN_SUBNET,omitempty"`
	LANIP         string `json:"GATEWAY_LAN_IP,omitempty"`
	TunIface      string `json:"GATEWAY_TUN_IFACE,omitempty"`
}

var lkgIface = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func (l LKGEnvSnapshot) valid() bool {
	if l.SchemaVersion != 1 || (l.NetworkMode != "side_router" && l.NetworkMode != "pbr_return") ||
		(l.ProxyEngine != "tproxy" && !(l.ProxyEngine == "tun" && l.NetworkMode == "side_router")) {
		return false
	}
	if _, err := time.Parse(time.RFC3339, l.SavedAt); err != nil {
		return false
	}
	for _, name := range []string{l.LANIface, l.TransitIface, l.TunIface} {
		if name != "" && !lkgIface.MatchString(name) {
			return false
		}
	}
	for _, raw := range []string{l.PBRGW, l.LANIP} {
		if ip, err := netip.ParseAddr(raw); raw != "" && (err != nil || !ip.Is4()) {
			return false
		}
	}
	p, err := netip.ParsePrefix(l.LANSubnet)
	return l.LANSubnet == "" || (err == nil && p.Addr().Is4())
}

func (c Config) saveLKGEnv() error {
	if c.LKGEnvFallback || (c.NetworkMode != "pbr_return" && c.NetworkMode != "side_router") {
		return nil
	}
	l := LKGEnvSnapshot{
		SchemaVersion: 1, SavedAt: time.Now().UTC().Format(time.RFC3339),
		NetworkMode: c.NetworkMode, ProxyEngine: c.ProxyEngine, PBRGW: c.PBRGW,
		LANIface: c.LANIface, TransitIface: c.TransitIface, LANSubnet: c.LANSubnet, LANIP: c.LANIP,
	}
	if c.ProxyEngine == "tun" {
		l.TunIface = c.TunIface
	}
	if !l.valid() {
		return fmt.Errorf("invalid topology for lkg-env.json")
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return atomicWriteFile(c.LKGEnvPath(), raw, 0600)
}

func (c *Config) applyLKGEnvFallback() {
	// Check the original values, before defaults such as pbr_return or tun0.
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("GATEWAY_NETWORK_MODE")))
	empty := func(key string) bool { return strings.TrimSpace(os.Getenv(key)) == "" }
	pbr := mode == "pbr_return" && (empty("GATEWAY_PBR_GW") || empty("GATEWAY_TRANSIT_IFACE"))
	lan := mode == "side_router" && empty("GATEWAY_LAN_IFACE")
	if mode != "" && !pbr && !lan {
		return
	}
	var l LKGEnvSnapshot
	raw, err := os.ReadFile(c.LKGEnvPath())
	if err != nil || json.Unmarshal(raw, &l) != nil || !l.valid() {
		log.Printf("warn: ignoring missing or invalid %s", c.LKGEnvPath())
		return
	}
	if mode != "" && mode != l.NetworkMode {
		return
	}
	if pbr && !(empty("GATEWAY_PBR_GW") && l.PBRGW != "" || empty("GATEWAY_TRANSIT_IFACE") && l.TransitIface != "") {
		return
	}
	if lan && l.LANIface == "" {
		return
	}

	env := make(map[string]string)
	fill := func(key string, dst *string, value string) {
		if value == "" || !empty(key) {
			return
		}
		*dst = value
		env[key] = value
		c.LKGEnvMissingFields = append(c.LKGEnvMissingFields, key)
	}
	if !lan {
		fill("GATEWAY_NETWORK_MODE", &c.NetworkMode, l.NetworkMode)
		fill("GATEWAY_PROXY_ENGINE", &c.ProxyEngine, l.ProxyEngine)
		fill("GATEWAY_PBR_GW", &c.PBRGW, l.PBRGW)
		fill("GATEWAY_TRANSIT_IFACE", &c.TransitIface, l.TransitIface)
	}
	if l.ProxyEngine == "tun" && c.ProxyEngine == "tun" {
		fill("GATEWAY_TUN_IFACE", &c.TunIface, l.TunIface)
	}
	fill("GATEWAY_LAN_IFACE", &c.LANIface, l.LANIface)
	fill("GATEWAY_LAN_SUBNET", &c.LANSubnet, l.LANSubnet)
	fill("GATEWAY_LAN_IP", &c.LANIP, l.LANIP)
	if env["GATEWAY_PBR_GW"] != "" && empty("PBR_PEER_IP") {
		env["PBR_PEER_IP"] = c.PBRGW
	}
	c.lkgEnvOverrides = env
	c.LKGEnvFallback = true
	c.LKGEnvSavedAt = l.SavedAt
}
