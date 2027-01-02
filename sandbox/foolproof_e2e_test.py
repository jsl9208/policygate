#!/usr/bin/env python3
"""Real Linux Docker Fault-Injection E2E Verification Suite (E2E-1 through E2E-5).

Validates the 4-layer foolproof rollback & escape-hatch defenses against live
Docker containers without touching host networking or leaving residual artifacts.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

SANDBOX_DIR = Path(__file__).resolve().parent
REPO_ROOT = SANDBOX_DIR.parent
SANDBOX_SH = SANDBOX_DIR / "sandbox.sh"
UPGRADE_SH = REPO_ROOT / "scripts" / "upgrade-gateway.sh"
RUNTIME_DIR = SANDBOX_DIR / ".runtime"

sys.path.insert(0, str(SANDBOX_DIR))
from ha_smoke_test import A, B, CLIENT, DOMAIN, ANSWER, HA, LAN, PANEL, TRANSIT, dns, kernel, status, vips, wait_for  # noqa: E402
from smoke_test import SmokeRunner  # noqa: E402

ALLOWED_LKG_ENV_KEYS = {
    "schema_version",
    "saved_at",
    "GATEWAY_NETWORK_MODE",
    "GATEWAY_PROXY_ENGINE",
    "GATEWAY_PBR_GW",
    "GATEWAY_LAN_IFACE",
    "GATEWAY_TRANSIT_IFACE",
    "GATEWAY_LAN_SUBNET",
    "GATEWAY_LAN_IP",
    "GATEWAY_TUN_IFACE",
}

SENSITIVE_MARKERS = (
    "token",
    "secret",
    "password",
    "psk",
    "admin",
    "sandbox-clash-secret",
    "sandbox-local-sub-token",
    "sandbox-trojan-pass",
)

TCP_MOCK_DNS_SCRIPT = r"""
import socket, struct, threading
from server import build_dns_response

def handle(conn):
    try:
        while True:
            hdr = conn.recv(2)
            if len(hdr) < 2:
                break
            length = struct.unpack("!H", hdr)[0]
            buf = b""
            while len(buf) < length:
                chunk = conn.recv(length - len(buf))
                if not chunk:
                    break
                buf += chunk
            if len(buf) < length:
                break
            resp = build_dns_response(buf)
            if resp:
                conn.sendall(struct.pack("!H", len(resp)) + resp)
    finally:
        conn.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 5353))
srv.listen(32)
print("READY", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"""

STANDALONE_MOCK_DNS_SCRIPT = r"""
import os, socket, struct, threading

RECORDS = {
    "overseas.sandbox.test": "198.51.100.20",
    "domestic.sandbox.test": "203.0.113.10",
    "echo.sandbox.test": "198.51.100.60",
}

def parse_name(pkt, off):
    labels = []
    while off < len(pkt):
        n = pkt[off]
        off += 1
        if n == 0:
            break
        if (n & 0xC0) == 0xC0:
            off += 1
            break
        labels.append(pkt[off:off+n].decode("ascii", "ignore"))
        off += n
    return ".".join(labels).lower(), off

def reply(pkt):
    if len(pkt) < 12:
        return None
    txid, flags, qd, _, _, _ = struct.unpack("!HHHHHH", pkt[:12])
    if qd < 1:
        return None
    qname, qend = parse_name(pkt, 12)
    if qend + 4 > len(pkt):
        return None
    qtype, qclass = struct.unpack("!HH", pkt[qend:qend+4])
    qwire = pkt[12:qend+4]
    rflags = 0x8480 | (flags & 0x0100)
    if qtype == 1 and qclass == 1:
        ip = RECORDS.get(qname, "203.0.113.99")
        return struct.pack("!HHHHHH", txid, rflags, 1, 1, 0, 0) + qwire + struct.pack("!HHHIH", 0xC00C, 1, 1, 30, 4) + socket.inet_aton(ip)
    return struct.pack("!HHHHHH", txid, rflags, 1, 0, 0, 0) + qwire

def udp_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 5353))
    while True:
        data, addr = s.recvfrom(4096)
        r = reply(data)
        if r:
            s.sendto(r, addr)

def tcp_conn(c):
    try:
        while True:
            hdr = c.recv(2)
            if len(hdr) < 2:
                break
            ln = struct.unpack("!H", hdr)[0]
            buf = b""
            while len(buf) < ln:
                ch = c.recv(ln - len(buf))
                if not ch:
                    break
                buf += ch
            if len(buf) < ln:
                break
            r = reply(buf)
            if r:
                c.sendall(struct.pack("!H", len(r)) + r)
    finally:
        c.close()

threading.Thread(target=udp_loop, daemon=True).start()
ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ts.bind(("0.0.0.0", 5353))
ts.listen(32)
while True:
    c, _ = ts.accept()
    threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()
"""

DNS_PROBE_SINGLE = r"""
import os, socket, struct, sys
server, proto, name, want = sys.argv[1:5]
q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
txid = os.urandom(2)
pkt = txid + struct.pack("!5H", 256, 1, 0, 0, 0) + q
if proto == "udp":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.5)
        s.sendto(pkt, (server, 53))
        resp, src = s.recvfrom(4096)
        assert src[0] == server, src
else:
    with socket.create_connection((server, 53), timeout=2.5) as s:
        s.settimeout(2.5)
        s.sendall(struct.pack("!H", len(pkt)) + pkt)
        hdr = s.recv(2)
        assert len(hdr) == 2, hdr
        ln = struct.unpack("!H", hdr)[0]
        resp = b""
        while len(resp) < ln:
            ch = s.recv(ln - len(resp))
            assert ch, "short tcp dns read"
            resp += ch
assert resp[:2] == txid, "txid mismatch"
flags, qd, an, _, _ = struct.unpack("!5H", resp[2:12])
assert (flags & 0x800f) == 0x8000 and qd == 1 and an >= 1, (hex(flags), qd, an)
ip = socket.inet_ntoa(resp[-4:])
assert ip == want, f"got {ip}, want {want}"
print(ip)
"""


def run_cmd(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None, timeout: float = 180.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"
        )
    return proc


def docker_exec(container: str, args: list[str], *, timeout: float = 20.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run_cmd(["docker", "exec", container, *args], timeout=timeout, check=check)


def docker_inspect(obj: str) -> dict[str, Any]:
    proc = run_cmd(["docker", "inspect", obj], timeout=15.0)
    data = json.loads(proc.stdout)
    return data[0]


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def full_compose_cmd(extra_files: list[Path] | None = None) -> list[str]:
    cmd = [
        "docker",
        "compose",
        "-f",
        str(SANDBOX_DIR / "docker-compose.sandbox.yml"),
        "-f",
        str(SANDBOX_DIR / "docker-compose.native.yml"),
        "-f",
        str(SANDBOX_DIR / "docker-compose.full.yml"),
    ]
    for f in extra_files or []:
        cmd.extend(["-f", str(f)])
    cmd.extend(["--profile", "full"])
    return cmd


def full_compose_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "SANDBOX_PORT": "18080",
            "SANDBOX_MODE": "full",
            "SANDBOX_DRIVER": "native_agent",
            "GATEWAY_NETWORK_MODE": "pbr_return",
            "GATEWAY_PROXY_ENGINE": "tproxy",
            "GATEWAY_LAN_IFACE": "auto",
            "GATEWAY_TRANSIT_IFACE": "auto",
            "GATEWAY_PBR_GW": "172.28.90.254",
            "DIAG_PBR_PROBE_ENABLED": "1",
        }
    )
    return env


def recreate_full_gateway(override_yaml: Path) -> None:
    cmd = full_compose_cmd([override_yaml]) + [
        "up",
        "-d",
        "--no-deps",
        "--no-build",
        "--force-recreate",
        "sandbox-gateway",
    ]
    run_cmd(cmd, cwd=SANDBOX_DIR, env=full_compose_env(), timeout=60.0)


def query_client_dns(client_container: str, server: str, proto: str, domain: str, want_ip: str, *, use_dig: bool = False) -> str:
    if use_dig:
        proto_flag = "+tcp" if proto == "tcp" else "+notcp"
        proc = docker_exec(client_container, ["dig", "+time=3", "+tries=1", proto_flag, f"@{server}", domain, "+short"], timeout=10.0)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if want_ip not in lines:
            raise AssertionError(f"dig {proto} @{server} {domain} got {lines}, want {want_ip}")
        return want_ip
    proc = docker_exec(client_container, ["python3", "-c", DNS_PROBE_SINGLE, server, proto, domain, want_ip], timeout=10.0)
    return proc.stdout.strip()


def wait_until(desc: str, fn, *, timeout: float = 25.0, interval: float = 0.3):
    deadline = time.monotonic() + timeout
    last_err: Any = None
    while time.monotonic() < deadline:
        try:
            val = fn()
            if val:
                return val
        except Exception as exc:
            last_err = exc
        time.sleep(interval)
    raise AssertionError(f"Timeout waiting for {desc}: {last_err}")


def assert_lkg_env_valid(raw_text: str) -> dict[str, Any]:
    data = json.loads(raw_text)
    unknown = set(data.keys()) - ALLOWED_LKG_ENV_KEYS
    if unknown:
        raise AssertionError(f"lkg-env.json contains unexpected non-whitelist keys: {unknown}")
    lowered = raw_text.lower()
    for marker in SENSITIVE_MARKERS:
        if marker in lowered:
            raise AssertionError(f"lkg-env.json contains sensitive marker {marker!r}")
    if data.get("schema_version") != 1:
        raise AssertionError(f"Unexpected lkg-env.json schema_version: {data}")
    if data.get("GATEWAY_NETWORK_MODE") != "pbr_return":
        raise AssertionError(f"Expected GATEWAY_NETWORK_MODE=pbr_return in lkg-env.json: {data}")
    if data.get("GATEWAY_PBR_GW") != "172.28.90.254" or data.get("GATEWAY_TRANSIT_IFACE") != "auto":
        raise AssertionError(f"Unexpected PBR fields in lkg-env.json: {data}")
    return data


def test_e2e_1_and_2() -> list[tuple[str, str]]:
    """Run E2E-1 (LKG env fallback) and E2E-2 (escape hatch :53 + panel/auto recovery)."""
    results: list[tuple[str, str]] = []
    tmpdir = Path(tempfile.mkdtemp(prefix="pg-e2e12-"))
    try:
        print("==> [E2E-1] Starting full + native_agent sandbox...")
        run_cmd([str(SANDBOX_SH), "up", "--mode", "full", "--driver", "native_agent"], cwd=REPO_ROOT, timeout=240.0)
        runner = SmokeRunner("http://127.0.0.1:18080", "full", "native_agent", RUNTIME_DIR)
        token = runner.read_ctl_token()

        # Confirm lkg-env.json persisted cleanly on startup with zero sensitive fields.
        raw_lkg = wait_until(
            "lkg-env.json persisted",
            lambda: docker_exec("sandbox-gateway", ["cat", "/var/lib/policygate-gateway/lkg-env.json"], check=False).stdout.strip(),
            timeout=15.0,
        )
        lkg_before = assert_lkg_env_valid(raw_lkg)
        saved_at_before = lkg_before["saved_at"]

        # Publish subscription & real routing config so proxy forwarding and panel reapply work end-to-end.
        runner.test_agh_in_panel_and_api()
        runner.test_subscription_compile_publish_and_sub_endpoints()
        live_sha = runner.http_json("GET", "/api/status")["live"]["commit_sha"]

        # Recreate sandbox-gateway WITHOUT GATEWAY_PBR_GW and GATEWAY_TRANSIT_IFACE.
        e2e1_override = tmpdir / "e2e1-missing-env.yml"
        e2e1_override.write_text(
            "services:\n"
            "  sandbox-gateway:\n"
            "    environment:\n"
            '      GATEWAY_PBR_GW: ""\n'
            '      GATEWAY_TRANSIT_IFACE: ""\n',
            encoding="utf-8",
        )
        recreate_full_gateway(e2e1_override)

        wait_until(
            "sandbox-gateway ready via LKG env fallback",
            lambda: runner.uds_json("GET", "/v1/readyz", token=token)[0] == 200,
            timeout=25.0,
        )
        gw_info = docker_inspect("sandbox-gateway")
        gw_state = gw_info["State"]
        if gw_state.get("Status") != "running" or int(gw_info.get("RestartCount", -1)) != 0:
            raise AssertionError(f"Expected single clean boot (0 restarts), got state={gw_state}, restarts={gw_info.get('RestartCount')}")

        hc_proc = docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-ctl", "-healthcheck"], check=False)
        if hc_proc.returncode != 0:
            raise AssertionError(f"Expected gateway-ctl -healthcheck exit 0, got {hc_proc.returncode}")

        nft_out = docker_exec("sandbox-gateway", ["nft", "list", "tables"]).stdout
        rule_out = docker_exec("sandbox-gateway", ["ip", "-4", "rule", "show"]).stdout
        if "policygate_pbr" not in nft_out or "policygate_tproxy" not in nft_out:
            raise AssertionError(f"Missing expected nftables after LKG fallback: {nft_out}")
        if "lookup 90" not in rule_out or "lookup 100" not in rule_out:
            raise AssertionError(f"Missing expected ip rules 90/100 after LKG fallback: {rule_out}")

        # Verify client DNS + TProxy forwarding work normally.
        runner.test_dataplane_agh_rewrite_and_realip_dns()
        runner.test_dataplane_e2e_tproxy_and_attribution()

        st_code, u_status = runner.uds_json("GET", "/v1/status", token=token)
        if st_code != 200 or u_status.get("lkg_env_fallback") is not True:
            raise AssertionError(f"Expected /v1/status lkg_env_fallback=true, got {st_code}: {u_status}")
        missing = set(u_status.get("lkg_env_missing_fields") or [])
        if missing != {"GATEWAY_PBR_GW", "GATEWAY_TRANSIT_IFACE"}:
            raise AssertionError(f"Unexpected lkg_env_missing_fields in /v1/status: {u_status}")

        runner.http_json("GET", "/api/gateway/capabilities?refresh=1")
        panel_status = runner.http_json("GET", "/api/status")
        safety = panel_status.get("gateway_safety") or {}
        if safety.get("lkg_env_fallback") is not True:
            raise AssertionError(f"Expected panel /api/status gateway_safety.lkg_env_fallback=true, got {panel_status}")
        if set(safety.get("lkg_env_missing_fields") or []) != {"GATEWAY_PBR_GW", "GATEWAY_TRANSIT_IFACE"}:
            raise AssertionError(f"Unexpected panel lkg_env_missing_fields: {safety}")

        # Ensure lkg-env.json on disk was NOT overwritten during fallback run.
        raw_lkg_after = docker_exec("sandbox-gateway", ["cat", "/var/lib/policygate-gateway/lkg-env.json"]).stdout.strip()
        if json.loads(raw_lkg_after).get("saved_at") != saved_at_before:
            raise AssertionError("lkg-env.json must not be overwritten during LKG fallback")

        e2e1_detail = (
            f"0 restarts, policygate_pbr+table 90 loaded, DNS+TProxy echo OK, "
            f"/v1/status & /api/status lkg_env_fallback=true missing={sorted(missing)}"
        )
        print(f"[PASS] E2E-1: {e2e1_detail}")
        results.append(("E2E-1", e2e1_detail))

        # ---------------- E2E-2: Escape Hatch :53 DNS + Panel/Auto Recovery ----------------
        print("==> [E2E-2] Starting single-node escape hatch :53 + panel/auto recovery...")
        # Enable TCP :5353 inside sandbox-mock-services alongside its UDP :5353 listener.
        docker_exec("sandbox-mock-services", ["python3", "-c", "import subprocess, sys; subprocess.Popen([sys.executable, '-c', sys.argv[1]], cwd='/app')", TCP_MOCK_DNS_SCRIPT])
        wait_until(
            "TCP :5353 mock DNS ready",
            lambda: docker_exec("sandbox-mock-services", ["python3", "-c", "import socket; s=socket.create_connection(('127.0.0.1', 5353), 1); s.close(); print('ok')"], check=False).stdout.strip() == "ok",
            timeout=10.0,
        )

        # 2A: Clear lkg-env.json and config.json.lkg, break config.json, enable built-in :53 DNS.
        docker_exec(
            "sandbox-gateway",
            ["sh", "-ec", "rm -f /var/lib/policygate-gateway/lkg-env.json /var/lib/policygate-gateway/config.json.lkg && printf '{ broken json' > /var/lib/policygate-gateway/config.json"],
        )
        e2e2a_override = tmpdir / "e2e2a-escape-config.yml"
        e2e2a_override.write_text(
            "services:\n"
            "  sandbox-gateway:\n"
            "    environment:\n"
            '      GATEWAY_BUILTIN_DNS_ENABLED: "1"\n'
            '      GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS: "172.28.10.60:5353"\n'
            '      GATEWAY_DNS_PORT: ""\n'
            '      GATEWAY_DNS_BYPASS_IPS: "172.28.10.3"\n',
            encoding="utf-8",
        )
        recreate_full_gateway(e2e2a_override)

        # Verify container enters escape hatch without crash-looping.
        def in_escape() -> bool:
            c, body = runner.uds_json("GET", "/v1/healthz", token=token)
            return c == 503 and body.get("status") == "escape_hatch" and body.get("escape_hatch") is True and body.get("dns_running") is True

        wait_until("gateway enters escape_hatch (2A config)", in_escape, timeout=20.0)
        gw_info_2a = docker_inspect("sandbox-gateway")
        if gw_info_2a["State"].get("Status") != "running" or int(gw_info_2a.get("RestartCount", -1)) != 0:
            raise AssertionError(f"Expected 0 restarts in escape hatch, got {gw_info_2a['State']}")

        # Background continuous UDP+TCP :53 DNS probe while in escape hatch & across recovery.
        stop_dns = threading.Event()
        dns_stats = {"udp_ok": 0, "tcp_ok": 0, "errors": []}

        def dns_worker() -> None:
            seq = 0
            while not stop_dns.is_set():
                seq += 1
                proto = "udp" if seq % 2 == 1 else "tcp"
                try:
                    got = query_client_dns("sandbox-client", "172.28.10.2", proto, "overseas.sandbox.test", "198.51.100.20", use_dig=True)
                    if got == "198.51.100.20":
                        dns_stats[f"{proto}_ok"] += 1
                except Exception as exc:
                    dns_stats["errors"].append(f"{proto} #{seq}: {exc}")
                time.sleep(0.15)

        t_dns = threading.Thread(target=dns_worker, daemon=True)
        t_dns.start()
        try:
            time.sleep(2.0)

            rc_rz, body_rz = runner.uds_json("GET", "/v1/readyz", token=token)
            if rc_rz != 503 or body_rz.get("ok") is not False:
                raise AssertionError(f"Expected /v1/readyz HTTP 503 in escape hatch, got {rc_rz}: {body_rz}")

            hc_esc = docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-ctl", "-healthcheck"], check=False)
            if hc_esc.returncode != 1:
                raise AssertionError(f"Expected gateway-ctl -healthcheck exit 1 in escape hatch, got {hc_esc.returncode}")

            dc_st, dns_st = runner.uds_json("GET", "/v1/dns/status", token=token)
            if dc_st != 200 or dns_st.get("escape_hatch") is not True or dns_st.get("escape_hatch_upstreams") != ["172.28.10.60:5353"]:
                raise AssertionError(f"Unexpected /v1/dns/status in escape hatch: {dc_st}: {dns_st}")

            # Panel remains reachable and exposes escape_hatch=true.
            runner.http_json("GET", "/api/gateway/capabilities?refresh=1")
            p_st = runner.http_json("GET", "/api/status")
            p_safety = p_st.get("gateway_safety") or {}
            if p_safety.get("escape_hatch") is not True or p_safety.get("escape_hatch_kind") != "config":
                raise AssertionError(f"Expected panel escape_hatch=true (kind=config), got {p_st.get('gateway_safety')}")

            # Push valid config through panel reapply -> gateway auto-exits escape hatch.
            reapply_res = runner.http_json("POST", f"/api/publish/reapply?sha={live_sha}", json_body={})
            if not reapply_res.get("ok"):
                raise AssertionError(f"Panel reapply failed during escape hatch recovery: {reapply_res}")

            wait_until(
                "gateway exits escape_hatch after panel reapply",
                lambda: runner.uds_json("GET", "/v1/readyz", token=token)[0] == 200,
                timeout=20.0,
            )
            time.sleep(1.5)
        finally:
            stop_dns.set()
            t_dns.join(timeout=8.0)

        if dns_stats["errors"] or dns_stats["udp_ok"] < 3 or dns_stats["tcp_ok"] < 3:
            raise AssertionError(f"E2E-2A :53 DNS probes failed or insufficient: {dns_stats}")

        hc_rec = docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-ctl", "-healthcheck"], check=False)
        if hc_rec.returncode != 0:
            raise AssertionError(f"Expected gateway-ctl -healthcheck exit 0 after recovery, got {hc_rec.returncode}")

        _, dns_st_after = runner.uds_json("GET", "/v1/dns/status", token=token)
        if dns_st_after.get("escape_hatch") is not False:
            raise AssertionError(f"Expected escape_hatch=false after recovery, got {dns_st_after}")

        # Verify new DNS queries after recovery hit primary sing-box (:1053).
        assert query_client_dns("sandbox-client", "172.28.10.2", "udp", "domestic.sandbox.test", "203.0.113.10", use_dig=True) == "203.0.113.10"
        assert query_client_dns("sandbox-client", "172.28.10.2", "tcp", "domestic.sandbox.test", "203.0.113.10", use_dig=True) == "203.0.113.10"
        _, qlog = runner.uds_json("GET", "/v1/dns/querylog?limit=10", token=token)
        if not any(it.get("reason") == "Upstream" and it.get("upstream") == "127.0.0.1:1053" for it in qlog.get("items") or []):
            raise AssertionError(f"Expected primary 127.0.0.1:1053 Upstream entries after recovery, got {qlog.get('items')[:5]}")

        runner.http_json("GET", "/api/gateway/capabilities?refresh=1")
        p_st_after = runner.http_json("GET", "/api/status")
        if (p_st_after.get("gateway_safety") or {}).get("escape_hatch") is not False:
            raise AssertionError(f"Expected panel escape_hatch=false after recovery, got {p_st_after.get('gateway_safety')}")

        # 2B: Invalid GATEWAY_TRANSIT_IFACE=nonexistent99 with empty lkg-env.json -> dataplane escape hatch -> 15s auto-heal.
        docker_exec("sandbox-gateway", ["rm", "-f", "/var/lib/policygate-gateway/lkg-env.json"])
        e2e2b_override = tmpdir / "e2e2b-bad-iface.yml"
        e2e2b_override.write_text(
            "services:\n"
            "  sandbox-gateway:\n"
            "    environment:\n"
            '      GATEWAY_BUILTIN_DNS_ENABLED: "1"\n'
            '      GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS: "172.28.10.60:5353"\n'
            '      GATEWAY_DNS_PORT: ""\n'
            '      GATEWAY_DNS_BYPASS_IPS: "172.28.10.3"\n'
            '      GATEWAY_TRANSIT_IFACE: "nonexistent99"\n',
            encoding="utf-8",
        )
        recreate_full_gateway(e2e2b_override)

        wait_until(
            "gateway enters dataplane escape_hatch (2B)",
            lambda: runner.uds_json("GET", "/v1/healthz", token=token)[1].get("escape_hatch_kind") == "dataplane",
            timeout=20.0,
        )
        assert query_client_dns("sandbox-client", "172.28.10.2", "udp", "overseas.sandbox.test", "198.51.100.20", use_dig=True) == "198.51.100.20"
        assert query_client_dns("sandbox-client", "172.28.10.2", "tcp", "overseas.sandbox.test", "198.51.100.20", use_dig=True) == "198.51.100.20"
        if docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-ctl", "-healthcheck"], check=False).returncode != 1:
            raise AssertionError("Expected -healthcheck exit 1 in dataplane escape hatch")

        # Bring up nonexistent99 dummy interface -> verify 15s background recoverLoop auto-heals!
        docker_exec(
            "sandbox-gateway",
            ["sh", "-ec", "ip link add nonexistent99 type dummy && ip addr add 172.28.90.99/24 dev nonexistent99 && ip link set nonexistent99 up && ip route replace 172.28.90.254/32 dev nonexistent99"],
        )
        wait_until(
            "15s background recoverLoop exits escape hatch",
            lambda: runner.uds_json("GET", "/v1/readyz", token=token)[0] == 200,
            timeout=28.0,
            interval=0.5,
        )

        e2e2_detail = (
            f"0 restarts, UDP={dns_stats['udp_ok']} & TCP={dns_stats['tcp_ok']} :53 probes 0 fail, "
            "healthz/readyz 503->200, healthcheck 1->0, panel reapply & 15s auto-heal verified, primary :1053 restored"
        )
        print(f"[PASS] E2E-2: {e2e2_detail}")
        results.append(("E2E-2", e2e2_detail))
        return results
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
        run_cmd([str(SANDBOX_SH), "down"], cwd=REPO_ROOT, timeout=90.0, check=False)


def test_e2e_3_and_5() -> list[tuple[str, str]]:
    """Run E2E-5 (HA upgrade drain/resume + unhealthy standby abort) and E2E-3 (HA escape hatch <3s failover)."""
    results: list[tuple[str, str]] = []
    tmpdir = Path(tempfile.mkdtemp(prefix="pg-e2e35-"))
    created_tags: list[str] = []
    try:
        panel_port = find_free_port()
        ha_compose = SANDBOX_DIR / "docker-compose.ha.yml"
        override = tmpdir / "ha-e2e-override.yml"
        override.write_text(
            "services:\n"
            "  sandbox-gateway-a:\n"
            '    image: "${GATEWAY_IMAGE:-pg-ha-sandbox-gateway:local}"\n'
            "  sandbox-policygate:\n"
            "    ports:\n"
            f'      - "127.0.0.1:{panel_port}:8080"\n'
            "    networks:\n"
            "      sandbox_lan:\n"
            "        ipv4_address: 172.28.10.50\n"
            "      ha_panel_mgmt: {}\n"
            "networks:\n"
            "  ha_panel_mgmt:\n"
            "    driver: bridge\n",
            encoding="utf-8",
        )

        # Clean up any prior sandbox and initialize .runtime cleanly for ha-pbr.
        run_cmd([str(SANDBOX_SH), "down"], cwd=REPO_ROOT, timeout=90.0, check=False)
        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        # Use sandbox.sh up --mode ha-pbr first so all certs/tokens/runtime files are generated identically,
        # then attach override for host panel port & variable image ref.
        run_cmd([str(SANDBOX_SH), "up", "--mode", "ha-pbr"], cwd=REPO_ROOT, timeout=240.0)

        env_file = tmpdir / ".env.ha"
        admin_token = (RUNTIME_DIR / "gateway" / "admin.token").read_text(encoding="utf-8").strip()
        env_file.write_text(
            f"HA_SANDBOX_ADMIN={admin_token}\n"
            "GATEWAY_NETWORK_MODE=pbr_return\n"
            "GATEWAY_TRANSIT_IFACE=eth1\n"
            "GATEWAY_PBR_GW=172.28.90.254\n"
            "ROUTER_LAN_IP=172.28.10.254\n"
            "GATEWAY_IMAGE=pg-ha-sandbox-gateway:local\n",
            encoding="utf-8",
        )
        ha_env = os.environ.copy()
        ha_env.update(
            {
                "HA_SANDBOX_ADMIN": admin_token,
                "GATEWAY_NETWORK_MODE": "pbr_return",
                "GATEWAY_TRANSIT_IFACE": "eth1",
                "GATEWAY_PBR_GW": "172.28.90.254",
                "ROUTER_LAN_IP": "172.28.10.254",
                "GATEWAY_IMAGE": "pg-ha-sandbox-gateway:local",
            }
        )
        run_cmd(
            [
                "docker",
                "compose",
                "-p",
                "pg-ha-sandbox",
                "-f",
                str(ha_compose),
                "-f",
                str(override),
                "--env-file",
                str(env_file),
                "up",
                "-d",
                "--no-build",
                "--force-recreate",
                "--wait",
                "--wait-timeout",
                "75",
                "sandbox-gateway-a",
                "sandbox-policygate",
            ],
            cwd=SANDBOX_DIR,
            env=ha_env,
            timeout=120.0,
        )

        ha = HA("ha-pbr")
        ha.join()
        ha.post("dns/rewrites", {"domain": DOMAIN, "answer": ANSWER})
        ha.activate()
        ha.owner(A)

        # Build healthy new tag pg-ha-sandbox-gateway:v2 with distinct image ID.
        v2_df = tmpdir / "Dockerfile.v2"
        v2_df.write_text("FROM pg-ha-sandbox-gateway:local\nLABEL pg.e2e.ha=\"v2\"\n", encoding="utf-8")
        run_cmd(["docker", "build", "-f", str(v2_df), "-t", "pg-ha-sandbox-gateway:v2", str(tmpdir)], timeout=60.0)
        created_tags.append("pg-ha-sandbox-gateway:v2")
        v2_id = run_cmd(["docker", "image", "inspect", "--format", "{{.Id}}", "pg-ha-sandbox-gateway:v2"]).stdout.strip()

        # ---------------- E2E-5: HA Upgrade Drain & Resume + Unhealthy Standby Refusal ----------------
        print("==> [E2E-5] Testing HA active primary upgrade (drain -> rebuild -> resume) + dead standby abort...")
        stop_load = threading.Event()
        load_stats = {"dns_ok": 0, "http_ok": 0, "errors": []}

        def ha_client_load() -> None:
            while not stop_load.is_set():
                try:
                    if dns(LAN) == LAN:
                        load_stats["dns_ok"] += 1
                    else:
                        load_stats["errors"].append("unexpected dns server ip")
                except Exception as exc:
                    load_stats["errors"].append(f"dns: {exc}")
                try:
                    ha.echo()
                    load_stats["http_ok"] += 1
                except Exception as exc:
                    load_stats["errors"].append(f"echo: {exc}")
                time.sleep(0.1)

        state_file = tmpdir / ".gateway-upgrade.prev"
        t_load = threading.Thread(target=ha_client_load, daemon=True)
        t_load.start()
        try:
            time.sleep(0.5)
            up_proc = run_cmd(
                [
                    str(UPGRADE_SH),
                    "-f",
                    str(ha_compose),
                    "--override-file",
                    str(override),
                    "--env-file",
                    str(env_file),
                    "--service",
                    "sandbox-gateway-a",
                    "--panel-url",
                    f"http://127.0.0.1:{panel_port}",
                    "--panel-token-file",
                    str(RUNTIME_DIR / "gateway" / "admin.token"),
                    "--state-file",
                    str(state_file),
                    "--skip-pull",
                    "--image",
                    "pg-ha-sandbox-gateway:v2",
                ],
                cwd=REPO_ROOT,
                timeout=120.0,
            )
            time.sleep(0.8)
        finally:
            stop_load.set()
            t_load.join(timeout=10.0)

        if "HA standby took over all VIPs" not in up_proc.stdout or "resumed standby duty" not in up_proc.stdout:
            raise AssertionError(f"Expected automatic HA drain & resume in upgrade output:\n{up_proc.stdout}")
        if load_stats["errors"] or load_stats["dns_ok"] < 5 or load_stats["http_ok"] < 5:
            raise AssertionError(f"Client continuous traffic saw errors during HA upgrade: {load_stats}")

        # Verify A is on v2 in standby and B holds both VIPs.
        if docker_inspect(A).get("Image") != v2_id:
            raise AssertionError(f"Expected {A} on {v2_id}, got {docker_inspect(A).get('Image')}")
        wait_until("A healthy standby after resume", lambda: ha.owner(B), timeout=15.0)

        # Switch VIPs back to A, stop standby B, wait for B offline, then attempt upgrade -> must refuse.
        ha.switchback()
        ha.owner(A)
        run_cmd(["docker", "stop", "-t", "5", B], timeout=20.0)
        wait_until(
            "panel sees standby B offline",
            lambda: any(g.get("gateway_id") == ha.standby and not g.get("online") for g in ha.http_json("GET", "/api/ha/status").get("gateways") or []),
            timeout=15.0,
        )
        a_cid_before = docker_inspect(A)["Id"]
        a_pid_before = docker_exec(A, ["pidof", "sing-box"]).stdout.strip()
        refuse_proc = run_cmd(
            [
                str(UPGRADE_SH),
                "-f",
                str(ha_compose),
                "--override-file",
                str(override),
                "--env-file",
                str(env_file),
                "--service",
                "sandbox-gateway-a",
                "--panel-url",
                f"http://127.0.0.1:{panel_port}",
                "--panel-token-file",
                str(RUNTIME_DIR / "gateway" / "admin.token"),
                "--state-file",
                str(state_file),
                "--skip-pull",
                "--image",
                "pg-ha-sandbox-gateway:local",
            ],
            cwd=REPO_ROOT,
            timeout=60.0,
            check=False,
        )
        if refuse_proc.returncode == 0 or "Refusing to drain" not in refuse_proc.stderr:
            raise AssertionError(f"Expected upgrade refusal when standby offline, got rc={refuse_proc.returncode}: {refuse_proc.stderr}")
        if docker_inspect(A)["Id"] != a_cid_before or docker_exec(A, ["pidof", "sing-box"]).stdout.strip() != a_pid_before:
            raise AssertionError("Primary gateway was touched despite standby being offline")
        if vips(kernel(A)) != ha.expected:
            raise AssertionError(f"Expected A to retain both VIPs after refused upgrade, got {vips(kernel(A))}")

        e2e5_detail = (
            f"auto drain->rebuild(v2)->resume OK (DNS={load_stats['dns_ok']}, HTTP={load_stats['http_ok']}, 0 fail); "
            "offline standby safely aborted upgrade with A untouched"
        )
        print(f"[PASS] E2E-5: {e2e5_detail}")
        results.append(("E2E-5", e2e5_detail))

        # ---------------- E2E-3: HA Escape Hatch <3s Failover ----------------
        print("==> [E2E-3] Testing HA primary escape hatch <3s VIP failover...")
        run_cmd(["docker", "start", B], timeout=20.0)
        wait_until("standby B online and healthy", lambda: ha.owner(A), timeout=20.0)
        time.sleep(3.2)  # Clear any post-election cooldown.

        # Inject a runtime-crashing sing-box config (duplicate port bind) onto A and kill current sing-box.
        # Watchchild retries 3 times within ~1.5s and enters Escape Hatch; haHealth immediately drops VIPs on crash 1/escape hatch.
        crash_cfg = {
            "log": {"level": "info"},
            "inbounds": [
                {"type": "mixed", "tag": "dup-a", "listen": "127.0.0.1", "listen_port": 17899},
                {"type": "mixed", "tag": "dup-b", "listen": "127.0.0.1", "listen_port": 17899},
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "experimental": {"clash_api": {"external_controller": "0.0.0.0:9095", "secret": "sandbox-clash-secret"}},
        }
        docker_exec(A, ["sh", "-ec", "printf '%s' \"$1\" > /var/lib/policygate-gateway/config.json", "_", json.dumps(crash_cfg)])
        t0 = time.monotonic()
        docker_exec(A, ["sh", "-ec", "kill -9 $(pidof sing-box)"])

        def b_took_over() -> bool:
            if vips(kernel(A)):
                return False
            if vips(kernel(B)) != ha.expected:
                return False
            return dns(LAN) == LAN

        wait_until("B takes over dual VIPs and serves :53", b_took_over, timeout=6.0, interval=0.08)
        failover_sec = time.monotonic() - t0
        if failover_sec >= 3.0:
            raise AssertionError(f"HA failover took {failover_sec:.3f}s (>= 3.0s)")

        # Wait for A to complete 3 crash retries and verify escape_hatch=true + local_healthy=false.
        token_a = (RUNTIME_DIR / "policygate" / "secrets" / "gateway-ctl.token").read_text(encoding="utf-8").strip()
        wait_until(
            "A enters escape hatch with local_healthy=false",
            lambda: status(A).get("local_healthy") is False and not vips(kernel(A)) and runner_http_healthz_escape(CLIENT, "172.28.10.2:9096", token_a),
            timeout=10.0,
            interval=0.2,
        )
        ha.echo()
        assert dns(LAN) == LAN

        e2e3_detail = (
            f"primary escape_hatch=true & local_healthy=false released 2 VIPs, "
            f"standby B took over dual VIPs + :53 + TProxy echo in {failover_sec * 1000:.0f}ms (<3000ms)"
        )
        print(f"[PASS] E2E-3: {e2e3_detail}")
        results.append(("E2E-3", e2e3_detail))
        return results
    finally:
        run_cmd([str(SANDBOX_SH), "down"], cwd=REPO_ROOT, timeout=90.0, check=False)
        run_cmd(["docker", "network", "rm", "pg-ha-sandbox_ha_panel_mgmt"], check=False)
        shutil.rmtree(tmpdir, ignore_errors=True)
        for tag in created_tags:
            run_cmd(["docker", "rmi", "-f", tag], check=False)
        run_cmd(["sh", "-ec", "for t in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^policygate-rollback:' || true); do docker rmi -f \"$t\"; done"], check=False)


def runner_http_healthz_escape(client_container: str, addr: str, token: str) -> bool:
    code = (
        "import http.client, json, sys\n"
        "c = http.client.HTTPConnection(sys.argv[1], timeout=3)\n"
        "c.request('GET', '/v1/healthz', headers={'Authorization': 'Bearer ' + sys.argv[2]})\n"
        "r = c.getresponse()\n"
        "d = json.loads(r.read().decode())\n"
        "print(json.dumps({'status': r.status, 'escape': d.get('escape_hatch'), 'dns': d.get('dns_running')}))\n"
    )
    proc = docker_exec(client_container, ["python3", "-c", code, addr, token], check=False)
    if proc.returncode != 0:
        return False
    try:
        parsed = json.loads(proc.stdout.strip())
        return parsed.get("status") == 503 and parsed.get("escape") is True and parsed.get("dns") is True
    except Exception:
        return False


def runner_uds_healthz_escape(ctl_volume: str, token: str) -> bool:
    code = (
        "import http.client, json, socket, sys\n"
        "c = http.client.HTTPConnection('gateway-ctl.local', timeout=3)\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect('/run/policygate/gateway-ctl.sock')\n"
        "c.sock = s\n"
        "c.request('GET', '/v1/healthz', headers={'Authorization': 'Bearer ' + sys.argv[1]})\n"
        "r = c.getresponse()\n"
        "d = json.loads(r.read().decode())\n"
        "print(json.dumps({'status': r.status, 'escape': d.get('escape_hatch'), 'dns': d.get('dns_running')}))\n"
    )
    proc = run_cmd(
        ["docker", "run", "--rm", "--network", "none", "-v", f"{ctl_volume}:/run/policygate:ro", "python:3.12-alpine", "python3", "-c", code, token],
        check=False,
        timeout=10.0,
    )
    if proc.returncode != 0:
        return False
    try:
        parsed = json.loads(proc.stdout.strip())
        return parsed.get("status") == 503 and parsed.get("escape") is True and parsed.get("dns") is True
    except Exception:
        return False


def test_e2e_4() -> tuple[str, str]:
    """Run E2E-4: bad image 30s auto-rollback with continuous :53 escape hatch + idempotent --rollback."""
    print("==> [E2E-4] Testing bad image 30s auto-rollback + escape hatch :53 + crash fast-abort + idempotent --rollback...")
    tmpdir = Path(tempfile.mkdtemp(prefix="pg-e2e4-"))
    net_name = f"pg-e2e4-net-{os.getpid()}"
    project = f"pg-e2e4-{os.getpid()}"
    dns_container = f"pg-e2e4-dns-{os.getpid()}"
    client_container = f"pg-e2e4-client-{os.getpid()}"
    gw_container = f"pg-e2e4-gw-{os.getpid()}"
    created_tags: list[str] = []
    try:
        # Ensure base native gateway image is built from current workspace sources.
        run_cmd(
            ["docker", "build", "-t", "pg-e2e4-gateway:good-v1", "-f", str(REPO_ROOT / "gateway" / "Dockerfile"), str(REPO_ROOT)],
            timeout=300.0,
        )
        created_tags.append("pg-e2e4-gateway:good-v1")
        good_v1_id = run_cmd(["docker", "image", "inspect", "--format", "{{.Id}}", "pg-e2e4-gateway:good-v1"]).stdout.strip()

        # Build good-v2 (healthy distinct image), bad-escape (passes sing-box check, fails dataplane -> :53 escape hatch),
        # and bad-crash (passes sing-box check, entrypoint exits 1 -> crash-loop fast rollback).
        (tmpdir / "Dockerfile.goodv2").write_text("FROM pg-e2e4-gateway:good-v1\nLABEL pg.e2e4.rev=\"good-v2\"\n", encoding="utf-8")
        run_cmd(["docker", "build", "-f", str(tmpdir / "Dockerfile.goodv2"), "-t", "pg-e2e4-gateway:good-v2", str(tmpdir)], timeout=60.0)
        created_tags.append("pg-e2e4-gateway:good-v2")
        good_v2_id = run_cmd(["docker", "image", "inspect", "--format", "{{.Id}}", "pg-e2e4-gateway:good-v2"]).stdout.strip()

        (tmpdir / "Dockerfile.badesc").write_text(
            "FROM pg-e2e4-gateway:good-v1\n"
            "RUN printf '#!/bin/sh\\nif [ \"$1\" = \"clear\" ]; then exit 0; fi\\necho \"injected dataplane failure\" >&2\\nexit 1\\n' > /usr/local/libexec/policygate-dataplane.sh && chmod 0755 /usr/local/libexec/policygate-dataplane.sh\n",
            encoding="utf-8",
        )
        run_cmd(["docker", "build", "-f", str(tmpdir / "Dockerfile.badesc"), "-t", "pg-e2e4-gateway:bad-escape", str(tmpdir)], timeout=60.0)
        created_tags.append("pg-e2e4-gateway:bad-escape")

        (tmpdir / "Dockerfile.badcrash").write_text(
            "FROM pg-e2e4-gateway:good-v1\n"
            "RUN rm -f /usr/local/bin/gateway-ctl && printf '#!/bin/sh\\nexit 1\\n' > /usr/local/bin/gateway-ctl && chmod 0755 /usr/local/bin/gateway-ctl\n",
            encoding="utf-8",
        )
        run_cmd(["docker", "build", "-f", str(tmpdir / "Dockerfile.badcrash"), "-t", "pg-e2e4-gateway:bad-crash", str(tmpdir)], timeout=60.0)
        created_tags.append("pg-e2e4-gateway:bad-crash")

        # Create isolated internal bridge network + mock DNS + probe client.
        run_cmd(["docker", "network", "create", "--internal", net_name])
        run_cmd(["docker", "run", "-d", "--name", dns_container, "--network", net_name, "python:3.12-alpine", "python3", "-c", STANDALONE_MOCK_DNS_SCRIPT])
        run_cmd(["docker", "run", "-d", "--name", client_container, "--network", net_name, "python:3.12-alpine", "sleep", "300"])

        dns_ip = run_cmd(["docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", dns_container]).stdout.strip()
        if not dns_ip:
            raise AssertionError("Failed to inspect mock DNS IP on isolated network")

        # Prepare isolated Compose directory using exact repo docker-compose.stack.yml + override.
        compose_dir = tmpdir / project
        compose_dir.mkdir()
        shutil.copy2(REPO_ROOT / "docker-compose.stack.yml", compose_dir / "docker-compose.stack.yml")
        secrets_dir = compose_dir / "secrets"
        secrets_dir.mkdir()
        (secrets_dir / "gateway-ctl.token").write_text("e2e4-test-token-value\n", encoding="utf-8")
        os.chmod(secrets_dir / "gateway-ctl.token", 0o600)

        bootstrap = json.loads((REPO_ROOT / "gateway" / "bootstrap-config.json").read_text(encoding="utf-8"))
        bootstrap["dns"]["servers"][0]["server"] = dns_ip
        bootstrap["dns"]["servers"][0]["server_port"] = 5353
        (compose_dir / "e2e4-bootstrap.json").write_text(json.dumps(bootstrap, indent=2), encoding="utf-8")

        env_file = compose_dir / ".env.stack"
        env_file.write_text(
            "GATEWAY_NETWORK_MODE=side_router\n"
            "GATEWAY_PROXY_ENGINE=tproxy\n"
            "GATEWAY_LAN_IFACE=eth0\n"
            f"GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS={dns_ip}:5353\n"
            "GATEWAY_IMAGE=pg-e2e4-gateway:good-v1\n",
            encoding="utf-8",
        )
        override = compose_dir / "e2e4-override.yml"
        override.write_text(
            "services:\n"
            "  gateway:\n"
            "    network_mode: !reset null\n"
            f"    container_name: {gw_container}\n"
            "    sysctls:\n"
            '      net.ipv4.ip_forward: "1"\n'
            '      net.ipv4.conf.all.rp_filter: "0"\n'
            '      net.ipv4.conf.default.rp_filter: "0"\n'
            '      net.ipv4.conf.all.send_redirects: "0"\n'
            '      net.ipv4.conf.default.send_redirects: "0"\n'
            "    environment:\n"
            "      GATEWAY_BOOTSTRAP_CONFIG: /etc/policygate-gateway/e2e4-bootstrap.json\n"
            '      GATEWAY_INTERCEPT_EXT_DNS: "0"\n'
            "    volumes:\n"
            f"      - {compose_dir / 'e2e4-bootstrap.json'}:/etc/policygate-gateway/e2e4-bootstrap.json:ro\n"
            "    networks:\n"
            "      - e2e4net\n"
            "networks:\n"
            "  e2e4net:\n"
            "    external: true\n"
            f"    name: {net_name}\n",
            encoding="utf-8",
        )

        run_cmd(
            [
                "docker",
                "compose",
                "-f",
                str(compose_dir / "docker-compose.stack.yml"),
                "-f",
                str(override),
                "--env-file",
                str(env_file),
                "up",
                "-d",
                "--no-build",
                "--wait",
                "--wait-timeout",
                "45",
                "gateway",
            ],
            cwd=compose_dir,
            timeout=90.0,
        )
        # Seed persistent /var/lib/policygate-gateway/config.json so sing-box check preflight validates a live config.
        docker_exec(gw_container, ["cp", "/etc/policygate-gateway/e2e4-bootstrap.json", "/var/lib/policygate-gateway/config.json"])
        gw_ip = run_cmd(["docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", gw_container]).stdout.strip()
        assert query_client_dns(client_container, gw_ip, "udp", "overseas.sandbox.test", "198.51.100.20") == "198.51.100.20"

        # 4A: Upgrade to bad-escape while continuously probing :53 DNS.
        state_file = compose_dir / ".gateway-upgrade.prev"
        stop_dns = threading.Event()
        dns_stats = {"ok": 0, "errors": [], "saw_container_recreated": False, "saw_escape_503": False}

        ctl_vol = f"{project}_gateway-ctl-run"
        def continuous_dns() -> None:
            seq = 0
            escape_dns_started = False
            while not stop_dns.is_set():
                seq += 1
                try:
                    info = run_cmd(
                        ["docker", "inspect", "--format", "{{.Config.Image}} {{.State.Running}} {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", gw_container],
                        check=False,
                        timeout=3.0,
                    ).stdout.strip().split()
                    if len(info) < 3:
                        time.sleep(0.1)
                        continue
                    cur_img, is_running, cur_ip = info[0], info[1] == "true", info[2]
                    if cur_img == "pg-e2e4-gateway:bad-escape" and is_running:
                        dns_stats["saw_container_recreated"] = True
                        if not dns_stats["saw_escape_503"]:
                            if runner_uds_healthz_escape(ctl_vol, "e2e4-test-token-value"):
                                dns_stats["saw_escape_503"] = True
                        got = query_client_dns(client_container, cur_ip, "udp", "overseas.sandbox.test", "198.51.100.20")
                        if got == "198.51.100.20":
                            escape_dns_started = True
                            dns_stats["ok"] += 1
                except Exception as exc:
                    info = run_cmd(
                        ["docker", "inspect", "--format", "{{.Config.Image}} {{.State.Running}}", gw_container],
                        check=False,
                        timeout=2.0,
                    ).stdout.strip().split()
                    if len(info) == 2 and info[0] == "pg-e2e4-gateway:bad-escape" and info[1] == "true" and escape_dns_started:
                        dns_stats["errors"].append(f"#{seq}: {exc}")
                time.sleep(0.25)

        t_dns = threading.Thread(target=continuous_dns, daemon=True)
        t_dns.start()
        t_start = time.monotonic()
        try:
            bad_esc_proc = run_cmd(
                [
                    str(UPGRADE_SH),
                    "-f",
                    str(compose_dir / "docker-compose.stack.yml"),
                    "--override-file",
                    str(override),
                    "--env-file",
                    str(env_file),
                    "--state-file",
                    str(state_file),
                    "--skip-pull",
                    "--image",
                    "pg-e2e4-gateway:bad-escape",
                ],
                cwd=REPO_ROOT,
                timeout=120.0,
                check=False,
            )
        finally:
            stop_dns.set()
            t_dns.join(timeout=10.0)
        esc_elapsed = time.monotonic() - t_start

        if bad_esc_proc.returncode != 1 or "Restored pg-e2e4-gateway:good-v1" not in bad_esc_proc.stdout:
            raise AssertionError(
                f"Expected rc=1 + auto-rollback for bad-escape, got rc={bad_esc_proc.returncode}:\n"
                f"OUT:\n{bad_esc_proc.stdout}\nERR:\n{bad_esc_proc.stderr}"
            )
        if docker_inspect(gw_container).get("Image") != good_v1_id:
            raise AssertionError("Gateway image ID was not rolled back to good-v1")
        if docker_exec(gw_container, ["/usr/local/bin/gateway-ctl", "-healthcheck"], check=False).returncode != 0:
            raise AssertionError("Rolled-back gateway did not pass healthcheck")
        # Ensure escape hatch :53 served cleanly with 503 healthz during bad-escape rollout.
        if not dns_stats["saw_container_recreated"] or not dns_stats["saw_escape_503"] or dns_stats["ok"] < 20 or dns_stats["errors"]:
            raise AssertionError(f"Expected steady :53 DNS during bad-escape rollout, got {dns_stats}")

        # 4B: Idempotent --rollback right after auto-rollback.
        rb1 = run_cmd([str(UPGRADE_SH), "--rollback", "--state-file", str(state_file)], cwd=REPO_ROOT, timeout=60.0)
        if "already healthy" not in rb1.stdout:
            raise AssertionError(f"Expected idempotent --rollback after auto-rollback, got:\n{rb1.stdout}")

        # 4C: Crash-loop fast-abort (<15s total, well below 30s timeout).
        t_crash = time.monotonic()
        bad_crash_proc = run_cmd(
            [
                str(UPGRADE_SH),
                "-f",
                str(compose_dir / "docker-compose.stack.yml"),
                "--override-file",
                str(override),
                "--env-file",
                str(env_file),
                "--state-file",
                str(state_file),
                "--skip-pull",
                "--image",
                "pg-e2e4-gateway:bad-crash",
            ],
            cwd=REPO_ROOT,
            timeout=90.0,
            check=False,
        )
        crash_elapsed = time.monotonic() - t_crash
        if bad_crash_proc.returncode != 1 or "crashed" not in bad_crash_proc.stderr or "Restored pg-e2e4-gateway:good-v1" not in bad_crash_proc.stdout:
            raise AssertionError(f"Expected crash fast-abort rollback, got rc={bad_crash_proc.returncode}: {bad_crash_proc.stderr}")
        if docker_inspect(gw_container).get("Image") != good_v1_id:
            raise AssertionError("Crash rollback did not restore good-v1 ID")

        # 4D: Healthy upgrade good-v1 -> good-v2, then one-line --rollback + second idempotent --rollback.
        run_cmd(
            [
                str(UPGRADE_SH),
                "-f",
                str(compose_dir / "docker-compose.stack.yml"),
                "--override-file",
                str(override),
                "--env-file",
                str(env_file),
                "--state-file",
                str(state_file),
                "--skip-pull",
                "--image",
                "pg-e2e4-gateway:good-v2",
            ],
            cwd=REPO_ROOT,
            timeout=90.0,
        )
        if docker_inspect(gw_container).get("Image") != good_v2_id:
            raise AssertionError("Upgrade to good-v2 did not switch image ID")
        rb2 = run_cmd([str(UPGRADE_SH), "--rollback", "--state-file", str(state_file)], cwd=REPO_ROOT, timeout=90.0)
        if docker_inspect(gw_container).get("Image") != good_v1_id or "Restored pg-e2e4-gateway:good-v1" not in rb2.stdout:
            raise AssertionError(f"Manual --rollback did not restore good-v1:\n{rb2.stdout}")
        rb3 = run_cmd([str(UPGRADE_SH), "--rollback", "--state-file", str(state_file)], cwd=REPO_ROOT, timeout=60.0)
        if "already healthy" not in rb3.stdout:
            raise AssertionError(f"Second --rollback was not idempotent:\n{rb3.stdout}")

        detail = (
            f"bad-escape 30s auto-rollback ({esc_elapsed:.1f}s, :53 escape ok={dns_stats['ok']}), "
            f"bad-crash fast-abort ({crash_elapsed:.1f}s), v1->v2->--rollback x2 idempotent"
        )
        print(f"[PASS] E2E-4: {detail}")
        return ("E2E-4", detail)
    finally:
        if (tmpdir / project / "docker-compose.stack.yml").is_file():
            run_cmd(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(tmpdir / project / "docker-compose.stack.yml"),
                    "-f",
                    str(tmpdir / project / "e2e4-override.yml"),
                    "--env-file",
                    str(tmpdir / project / ".env.stack"),
                    "down",
                    "-v",
                    "--remove-orphans",
                ],
                cwd=tmpdir / project,
                timeout=60.0,
                check=False,
            )
        run_cmd(["docker", "rm", "-f", gw_container, client_container, dns_container], check=False)
        run_cmd(["docker", "network", "rm", net_name], check=False)
        for tag in created_tags:
            run_cmd(["docker", "rmi", "-f", tag], check=False)
        run_cmd(["sh", "-ec", "for t in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^policygate-rollback:' || true); do docker rmi -f \"$t\"; done"], check=False)
        shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", default="all", help="Comma-separated cases among 1,2,3,4,5 or 'all'")
    args = parser.parse_args()

    selected = {"1", "2", "3", "4", "5"} if args.cases == "all" else {c.strip() for c in args.cases.split(",") if c.strip()}
    results: list[tuple[str, str]] = []

    if selected & {"1", "2"}:
        results.extend(test_e2e_1_and_2())
    if selected & {"3", "5"}:
        results.extend(test_e2e_3_and_5())
    if "4" in selected:
        results.append(test_e2e_4())

    print("=== Fault-Injection E2E Summary ===")
    for name, detail in results:
        print(f"[PASS] {name}: {detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
