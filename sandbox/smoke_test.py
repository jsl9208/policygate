#!/usr/bin/env python3
"""Automated End-to-End Smoke Suite for PolicyGate Isolated Sandbox (lite + full).

Uses pure Python 3 stdlib (zero host pip dependencies required) so it runs identically
on macOS, Linux, and minimal container hosts.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SANDBOX_SUB_TOKEN = "sandbox-local-sub-token"
FAKEIP_NETS = (
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("28.0.0.0/8"),
)
SENSITIVE_MOCK_SECRETS = (
    "sandbox-trojan-pass",
    "sandbox-ss-pass",
    "sandbox-hy2-pass",
    "sandbox-tuic-pass",
    "sandbox-anytls-pass",
    "11111111-2222-3333-4444-555555555555",
    "22222222-3333-4444-5555-666666666666",
    "33333333-4444-5555-6666-777777777777",
)


def is_fakeip(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in FAKEIP_NETS)


class SmokeRunner:
    def __init__(self, base_url: str, mode: str, runtime_dir: Path) -> None:
        self.base_url = base_url.rstrip("/")
        self.mode = mode
        self.runtime_dir = runtime_dir
        self.results: list[tuple[str, bool, str]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn() or "ok"
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append((name, True, f"{detail} ({ms}ms)"))
            print(f"[PASS] {name}: {detail} ({ms}ms)")
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append((name, False, f"{exc} ({ms}ms)"))
            print(f"[FAIL] {name}: {exc} ({ms}ms)")

    def http_request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, dict[str, str], bytes]:
        url = f"{self.base_url}{path}"
        data = None
        headers = {"Accept": "*/*"}
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, resp.read()
        except urllib.error.HTTPError as err:
            hdrs = {k.lower(): v for k, v in err.headers.items()}
            return err.code, hdrs, err.read()

    def http_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        timeout: float = 20.0,
        expect_status: int = 200,
    ) -> Any:
        status, _, raw = self.http_request(method, path, json_body=json_body, timeout=timeout)
        if status != expect_status:
            raise AssertionError(
                f"{method} {path} expected HTTP {expect_status}, got {status}: {raw.decode('utf-8', errors='replace')[:300]}"
            )
        return json.loads(raw.decode("utf-8"))

    def http_sse_result(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        timeout: float = 90.0,
    ) -> dict[str, Any]:
        status, _, raw = self.http_request("POST", path, json_body=payload, timeout=timeout)
        if status != 200:
            raise AssertionError(f"POST {path} returned HTTP {status}: {raw.decode('utf-8', errors='replace')[:300]}")
        text = raw.decode("utf-8", errors="replace")
        current_event = ""
        final_result: dict[str, Any] | None = None
        for line in text.splitlines():
            if line.startswith("event:"):
                current_event = line.split(":", 1)[1].strip()
            elif line.startswith("data:") and current_event == "result":
                final_result = json.loads(line.split(":", 1)[1].strip())
        if final_result is None:
            raise AssertionError(f"SSE stream from {path} did not emit a 'result' event")
        return final_result

    def docker_exec(self, container: str, cmd: list[str], *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "exec", container, *cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    # ---------------- 1. Core HTTP & UI Endpoints ----------------

    def test_core_endpoints(self) -> str:
        for path in ("/health", "/", "/api/features"):
            status, _, body = self.http_request("GET", path)
            if status != 200:
                raise AssertionError(f"GET {path} returned HTTP {status}")
            if not body:
                raise AssertionError(f"GET {path} returned empty body")
        feats = self.http_json("GET", "/api/features")
        if not feats.get("gateway_configured") or not feats.get("conn_agents_configured"):
            raise AssertionError(f"Unexpected features flags: {feats}")
        return "/health, /, /api/features all HTTP 200"

    # ---------------- 2. AdGuard Home Setup & Live API ----------------

    def test_agh_in_panel_and_api(self) -> str:
        test_res = self.http_json(
            "POST",
            "/api/dns/config/test",
            json_body={
                "url": "http://172.28.10.3",
                "username": "admin",
                "password": "sandbox-pass",
                "timeout_seconds": 5.0,
            },
        )
        if not test_res.get("ok"):
            raise AssertionError(f"AGH config test failed: {test_res}")

        save_res = self.http_json(
            "PUT",
            "/api/dns/config",
            json_body={
                "url": "http://172.28.10.3",
                "username": "admin",
                "password": "sandbox-pass",
                "timeout_seconds": 5.0,
            },
        )
        if not save_res.get("configured"):
            raise AssertionError(f"AGH config save did not mark configured: {save_res}")

        agh_env = self.runtime_dir / "policygate" / "secrets" / "agh.env"
        if agh_env.exists():
            mode = stat.S_IMODE(agh_env.stat().st_mode)
            if mode != 0o600:
                raise AssertionError(f"Expected agh.env mode 0600, got {oct(mode)}")

        status_data = self.http_json("GET", "/api/dns/status")
        for key in ("configured", "reachable", "aaaa_disabled", "cache_optimistic"):
            if not status_data.get(key):
                raise AssertionError(f"AGH status missing/false {key}: {status_data}")

        rewrites = self.http_json("GET", "/api/dns/rewrites")
        items = rewrites.get("items") or []
        if not any(r.get("domain") == "sandbox.local" and r.get("answer") == "172.28.10.50" for r in items):
            raise AssertionError(f"Seeded rewrite sandbox.local -> 172.28.10.50 not found: {items}")

        # Test temporary rewrite add + delete roundtrip
        tmp_domain = "temp-smoke.sandbox.local"
        self.http_json("POST", "/api/dns/rewrites", json_body={"domain": tmp_domain, "answer": "172.28.10.50", "enabled": True})
        after_add = self.http_json("GET", "/api/dns/rewrites").get("items") or []
        if not any(r.get("domain") == tmp_domain for r in after_add):
            raise AssertionError("Temporary rewrite was not added")
        self.http_json("DELETE", "/api/dns/rewrites", json_body={"domain": tmp_domain, "answer": "172.28.10.50"})
        after_del = self.http_json("GET", "/api/dns/rewrites").get("items") or []
        if any(r.get("domain") == tmp_domain for r in after_del):
            raise AssertionError("Temporary rewrite was not deleted")

        # Fast querylog check (< 1s)
        t0 = time.monotonic()
        qlog = self.http_json("GET", "/api/dns/querylog?response_status=blocked&mode=fast")
        elapsed = time.monotonic() - t0
        if elapsed >= 1.0:
            raise AssertionError(f"AGH fast querylog took {elapsed:.2f}s (>= 1.0s)")
        if "items" not in qlog:
            raise AssertionError(f"Unexpected querylog payload: {qlog}")

        return f"AGH {status_data.get('version')} configured (0600), rewrites CRUD ok, querylog {int(elapsed * 1000)}ms"

    # ---------------- 3. External Subscription + 3-Target Compile & Publish ----------------

    def test_subscription_compile_publish_and_sub_endpoints(self) -> str:
        # Clean up any pre-existing smoke subscription so repeated smoke runs stay idempotent
        existing = self.http_json("GET", "/api/subscriptions").get("subscriptions") or []
        for item in existing:
            if item.get("name") == "Sandbox Mock Provider" and item.get("id"):
                self.http_json("DELETE", f"/api/subscriptions/{item['id']}")

        raw_sub_url = "http://172.28.10.60:8090/sub/clash.yaml"
        created_resp = self.http_json(
            "POST",
            "/api/subscriptions",
            json_body={
                "name": "Sandbox Mock Provider",
                "url": raw_sub_url,
                "enabled": True,
                "user_agent": "clash-verge",
                "use_proxy": False,
                "sync_now": True,
            },
            timeout=30.0,
        )
        raw_json = json.dumps(created_resp, ensure_ascii=False)
        if "/sub/clash.yaml" in raw_json:
            raise AssertionError("Raw subscription URL leaked in POST /api/subscriptions response")

        sub = created_resp.get("subscription") or {}
        sub_id = sub.get("id")
        if not sub_id:
            raise AssertionError(f"Missing subscription id: {sub}")
        if not sub.get("url_masked", "").startswith("http://172.28.10.60:8090/"):
            raise AssertionError(f"Unexpected url_masked: {sub.get('url_masked')}")

        userinfo = sub.get("userinfo") or {}
        if userinfo.get("total") != 214748364800 or userinfo.get("download") != 42949672960:
            raise AssertionError(f"Subscription-Userinfo mismatch: {userinfo}")
        if int(sub.get("filtered_out_count") or 0) < 2:
            raise AssertionError(f"Expected >=2 banner info nodes filtered out, got: {sub}")

        nodes_resp = self.http_json("GET", f"/api/subscriptions/{sub_id}/nodes")
        nodes_text = json.dumps(nodes_resp, ensure_ascii=False)
        for secret in SENSITIVE_MOCK_SECRETS:
            if secret in nodes_text:
                raise AssertionError(f"Credential leaked in /api/subscriptions/{sub_id}/nodes!")
        if "剩余流量" in nodes_text or "官网：" in nodes_text:
            raise AssertionError("Banner info node was not filtered out!")

        nodes = nodes_resp.get("nodes") or []
        if len(nodes) != 9:
            raise AssertionError(f"Expected 9 kept multi-protocol nodes, got {len(nodes)}")
        by_type = {n.get("type"): n for n in nodes}
        for proto in ("trojan", "shadowsocks", "vmess", "hysteria2", "vless", "tuic", "anytls"):
            if proto not in by_type:
                raise AssertionError(f"Missing expected protocol '{proto}' in parsed nodes")
        # Verify 3-target compatibility flags
        for proto in ("trojan", "shadowsocks", "vmess", "hysteria2", "anytls"):
            compat = by_type[proto].get("client_compat") or {}
            if not (compat.get("singbox") and compat.get("clash") and compat.get("surge")):
                raise AssertionError(f"Expected 3-target client_compat for {proto}, got {compat}")
        for proto in ("vless", "tuic"):
            compat = by_type[proto].get("client_compat") or {}
            if not (compat.get("singbox") and compat.get("clash") and compat.get("surge") is False):
                raise AssertionError(f"Expected Surge-incompatible client_compat for {proto}, got {compat}")

        # Preview with real sing-box check, mihomo -t, Surge check, and remote SSH gateway check
        preview_res = self.http_sse_result(
            "/api/publish/preview",
            {"check_remote": False, "check_router": True},
        )
        if not preview_res.get("passed"):
            raise AssertionError(f"Publish preview failed: {preview_res.get('errors')}")

        # Apply + reload gateway via SSH
        apply_res = self.http_sse_result(
            "/api/publish/apply",
            {
                "message": "Sandbox smoke publish",
                "check_remote": False,
                "check_router": True,
                "reload_momo": True,
            },
        )
        if not apply_res.get("passed") or not apply_res.get("applied") or not apply_res.get("momo_reloaded"):
            raise AssertionError(f"Publish apply/reload failed: {apply_res}")

        # Verify /sub endpoints for sing-box, Mihomo (clash), and Surge
        st_sb, _, raw_sb = self.http_request("GET", f"/sub?token={SANDBOX_SUB_TOKEN}&target=singbox")
        if st_sb != 200:
            raise AssertionError(f"/sub target=singbox returned HTTP {st_sb}")
        sb_cfg = json.loads(raw_sb.decode("utf-8"))
        sb_tags = {o.get("tag") for o in sb_cfg.get("outbounds") or [] if isinstance(o, dict)}
        for expected_tag in ("🇭🇰 HK-01 Trojan", "🇯🇵 JP-02 VLESS", "🇸🇬 SG-02 AnyTLS"):
            if expected_tag not in sb_tags:
                raise AssertionError(f"sing-box /sub missing node {expected_tag}")

        st_cl, _, raw_cl = self.http_request("GET", f"/sub?token={SANDBOX_SUB_TOKEN}&target=clash")
        if st_cl != 200:
            raise AssertionError(f"/sub target=clash returned HTTP {st_cl}")
        cl_text = raw_cl.decode("utf-8")
        for marker in ("proxies:", "proxy-groups:", "rules:", "HK-01 Trojan", "SG-02 AnyTLS"):
            if marker not in cl_text:
                raise AssertionError(f"Mihomo /sub missing expected marker '{marker}'")

        st_sg, _, raw_sg = self.http_request("GET", f"/sub?token={SANDBOX_SUB_TOKEN}&target=surge")
        if st_sg != 200:
            raise AssertionError(f"/sub target=surge returned HTTP {st_sg}")
        sg_text = raw_sg.decode("utf-8")
        for sec in ("[General]", "[Proxy]", "[Proxy Group]", "[Rule]"):
            if sec not in sg_text:
                raise AssertionError(f"Surge /sub missing section {sec}")

        # Extract [Proxy] section and assert ZERO '= direct' fallback for unsupported protocols
        proxy_lines: list[str] = []
        in_proxy = False
        for line in sg_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_proxy = stripped == "[Proxy]"
                continue
            if in_proxy and stripped and not stripped.startswith("#"):
                proxy_lines.append(stripped)
        bad_direct = [
            l for l in proxy_lines
            if "= direct" in l.lower()
            and not l.startswith("DIRECT ")
            and not l.startswith("DIRECT=")
            and not l.startswith("COMPATIBLE ")
            and not l.startswith("COMPATIBLE=")
        ]
        if bad_direct:
            raise AssertionError(f"Surge [Proxy] has forbidden '= direct' fallback: {bad_direct}")
        for unsupported in ("JP-02 VLESS", "US-02 TUIC"):
            if any(unsupported in l for l in proxy_lines):
                raise AssertionError(f"Surge [Proxy] leaked unsupported protocol node: {unsupported}")
        if not any("SG-02 AnyTLS" in l and "= anytls," in l for l in proxy_lines):
            raise AssertionError(f"Surge [Proxy] missing expected AnyTLS node 'SG-02 AnyTLS': {proxy_lines}")

        # Wait briefly for gateway Clash API to reflect reloaded outbounds
        for _ in range(20):
            try:
                prx = self.http_json("GET", "/api/clash/proxies", timeout=3.0)
                if "🇭🇰 HK-01 Trojan" in (prx.get("proxies") or {}):
                    break
            except Exception:
                pass
            time.sleep(0.5)
        else:
            raise AssertionError("Gateway did not load published sing-box config within 10s")

        return f"9 nodes (7 protocols), filtered {sub.get('filtered_out_count')} banners, 3-target + SSH reload verified"

    # ---------------- 4. WebSocket Real-Time Logs ----------------

    def test_websocket_logs(self) -> str:
        parsed = urllib.parse.urlparse(self.base_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")

        req = (
            f"GET /api/runtime/logs/ws?level=info HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")

        sock = socket.create_connection((host, port), timeout=5.0)
        try:
            sock.settimeout(5.0)
            sock.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            header_block = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = header_block.splitlines()
            if not lines or "101" not in lines[0]:
                raise AssertionError(f"Expected HTTP 101 Switching Protocols, got: {lines[0] if lines else '<empty>'}")
            hdr_map = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdr_map[k.strip().lower()] = v.strip()
            if hdr_map.get("sec-websocket-accept") != expected_accept:
                raise AssertionError("Invalid Sec-WebSocket-Accept header")
        finally:
            sock.close()
        return "HTTP 101 Switching Protocols verified"

    # ---------------- 5. One-Click Chain Diagnostics ----------------

    def test_chain_diagnostics(self) -> str:
        res = self.http_json("POST", "/api/diagnostics/run", timeout=25.0)
        checks = {c["id"]: c for c in res.get("checks") or []}
        required_ok = ["agh", "dns_realip", "gateway_proxy", "conn_agents"]
        if self.mode == "full":
            required_ok.append("pbr_return")

        bad = []
        for cid in required_ok:
            c = checks.get(cid)
            if not c or c.get("status") != "ok":
                bad.append(f"{cid}={(c or {}).get('status')}: {(c or {}).get('summary')}")
        if bad:
            raise AssertionError("Diagnostics not all green: " + "; ".join(bad))

        if self.mode == "lite" and (checks.get("pbr_return") or {}).get("status") != "skipped":
            raise AssertionError(f"Expected pbr_return=skipped in lite mode, got {checks.get('pbr_return')}")

        # Double-check zero FakeIP in dns_realip details
        dns_results = ((checks["dns_realip"].get("details") or {}).get("results")) or []
        for item in dns_results:
            if item.get("fake_ips") or not item.get("real_ips"):
                raise AssertionError(f"Unexpected dns_realip probe item: {item}")

        summary_str = ", ".join(f"{cid}={checks[cid]['status']}" for cid in ("agh", "dns_realip", "gateway_proxy", "pbr_return", "conn_agents"))
        return f"overall={res.get('status')} ({summary_str})"

    # ---------------- 6. Full-Mode Network-Layer Proofs ----------------

    def test_full_agh_rewrite_and_realip_dns(self) -> str:
        p1 = self.docker_exec("sandbox-client", ["dig", "+time=3", "+tries=1", "@172.28.10.3", "sandbox.local", "+short"])
        ans1 = [l.strip() for l in p1.stdout.splitlines() if l.strip()]
        if "172.28.10.50" not in ans1:
            raise AssertionError(f"AGH rewrite sandbox.local failed: rc={p1.returncode}, out={p1.stdout!r}, err={p1.stderr!r}")

        p2 = self.docker_exec("sandbox-client", ["dig", "+time=3", "+tries=1", "@172.28.10.3", "overseas.sandbox.test", "+short"])
        ans2 = [l.strip() for l in p2.stdout.splitlines() if l.strip()]
        if not ans2 or any(is_fakeip(ip) for ip in ans2):
            raise AssertionError(f"RealIP DNS overseas.sandbox.test failed: out={ans2}, err={p2.stderr!r}")

        return f"sandbox.local->{ans1[0]}, overseas.sandbox.test->{ans2[0]} (RealIP)"

    def test_full_external_udp53_pbr_dstnat(self) -> str:
        proc = self.docker_exec(
            "sandbox-client",
            ["dig", "+time=4", "+tries=1", "@198.51.100.53", "overseas.sandbox.test"],
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0:
            raise AssertionError(f"External UDP/53 dig failed (rc={proc.returncode}): {combined[:300]}")
        if "unexpected source" in combined.lower():
            raise AssertionError(f"Source-IP mismatch detected in external UDP/53 reply: {combined[:300]}")
        if "198.51.100.20" not in proc.stdout:
            raise AssertionError(f"Expected 198.51.100.20 in external UDP/53 reply: {proc.stdout[:300]}")
        return "dig @198.51.100.53 -> 198.51.100.20 via pbr_return dstnat (0 source mismatch)"

    def test_full_e2e_tproxy_exclude_nat_and_attribution(self) -> str:
        curl_holder: dict[str, Any] = {}

        def _run_curl() -> None:
            proc = self.docker_exec(
                "sandbox-client",
                ["curl", "-fsS", "--max-time", "10", "http://echo.sandbox.test:8090/echo?delay_ms=2000"],
                timeout=15.0,
            )
            curl_holder["proc"] = proc

        t = threading.Thread(target=_run_curl, daemon=True)
        t.start()

        observed_conn: dict[str, Any] | None = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and t.is_alive():
            try:
                data = self.http_json("GET", "/api/clash/connections", timeout=2.0)
                for conn in data.get("connections") or []:
                    meta = conn.get("metadata") or {}
                    src_ip = str(meta.get("sourceIP") or "")
                    host = str(meta.get("host") or "")
                    dst_ip = str(meta.get("destinationIP") or "")
                    if src_ip == "172.28.10.88" and (host == "echo.sandbox.test" or dst_ip == "198.51.100.60"):
                        observed_conn = conn
                        break
                if observed_conn is not None:
                    break
            except Exception:
                pass
            time.sleep(0.15)

        t.join(timeout=12.0)
        proc: subprocess.CompletedProcess[str] | None = curl_holder.get("proc")
        if proc is None or proc.returncode != 0:
            err_msg = "" if proc is None else f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}"
            raise AssertionError(f"End-to-end TProxy curl failed: {err_msg}")

        echo_json = json.loads(proc.stdout)
        if not echo_json.get("ok") or echo_json.get("remote_ip") != "172.28.10.61":
            raise AssertionError(
                f"Expected echo traffic to exit through sandbox-mock-proxy (172.28.10.61), got: {echo_json}"
            )

        if observed_conn is None:
            raise AssertionError(
                "Did not observe real client sourceIP 172.28.10.88 in /api/clash/connections during active TProxy flow"
            )
        chains = observed_conn.get("chains") or []
        if not chains or any(c in ("DIRECT", "🎯 全球直连") for c in chains):
            raise AssertionError(f"Expected encrypted proxy chain, got chains={chains}")

        return f"sourceIP=172.28.10.88 (no NAT), exit={echo_json['remote_ip']}, chains={chains}"

    def test_full_agh_fallback_resilience(self) -> str:
        stop_proc = self.docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-reload", "stop"])
        if stop_proc.returncode != 0:
            raise AssertionError(f"Failed to stop sing-box in gateway: {stop_proc.stderr}")

        try:
            # Wait for sing-box Clash API to go down
            for _ in range(20):
                st, _, _ = self.http_request("GET", "/api/clash/version", timeout=1.5)
                if st >= 500:
                    break
                time.sleep(0.2)

            # Query an uncached domain via AGH -> must succeed via fallback_dns (172.28.10.60:5353)
            uncached_domain = f"fallback-{int(time.time())}.sandbox.test"
            dig_proc = self.docker_exec(
                "sandbox-client",
                ["dig", "+time=4", "+tries=1", "@172.28.10.3", uncached_domain, "+short"],
            )
            ans = [l.strip() for l in dig_proc.stdout.splitlines() if l.strip()]
            if dig_proc.returncode != 0 or not ans or is_fakeip(ans[0]):
                raise AssertionError(
                    f"AGH fallback DNS failed for {uncached_domain}: rc={dig_proc.returncode}, out={dig_proc.stdout!r}, err={dig_proc.stderr!r}"
                )
        finally:
            self.docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-reload", "start"])

        # Confirm gateway sing-box recovers cleanly
        recovered = False
        for _ in range(30):
            try:
                ver = self.http_json("GET", "/api/clash/version", timeout=2.0)
                if ver.get("version"):
                    recovered = True
                    break
            except Exception:
                pass
            time.sleep(0.3)
        if not recovered:
            raise AssertionError("Gateway sing-box did not recover after restart")

        return f"uncached {uncached_domain}->{ans[0]} via fallback_dns while gateway stopped, then gateway recovered"

    def run_all(self) -> int:
        print(f"=== PolicyGate Sandbox Smoke Suite (mode={self.mode}, url={self.base_url}) ===")
        self.check("1. Core HTTP & UI endpoints", self.test_core_endpoints)
        self.check("2. AdGuard Home setup & live API", self.test_agh_in_panel_and_api)
        self.check("3. External subscription, 3-target compile, publish & /sub", self.test_subscription_compile_publish_and_sub_endpoints)
        self.check("4. WebSocket real-time logs (/api/runtime/logs/ws)", self.test_websocket_logs)
        self.check("5. One-Click Chain Diagnostics (/api/diagnostics/run)", self.test_chain_diagnostics)

        if self.mode == "full":
            self.check("6a. [full] AGH rewrite & RealIP DNS from sandbox-client", self.test_full_agh_rewrite_and_realip_dns)
            self.check("6b. [full] External UDP/53 intercept via pbr_return dstnat", self.test_full_external_udp53_pbr_dstnat)
            self.check("6c. [full] PBR Exclude-NAT + TProxy + Encrypted Tunnel + Real Client IP", self.test_full_e2e_tproxy_exclude_nat_and_attribution)
            self.check("6d. [full] AGH fallback_dns resilience & gateway recovery", self.test_full_agh_fallback_resilience)

        passed = sum(1 for _, ok, _ in self.results if ok)
        total = len(self.results)
        print(f"=== Summary: {passed}/{total} PASSED ===")
        return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="PolicyGate Sandbox E2E Smoke Suite")
    parser.add_argument("--mode", choices=("lite", "full"), default="lite")
    parser.add_argument("--base-url", default="http://127.0.0.1:18080")
    parser.add_argument("--runtime-dir", default=str(Path(__file__).resolve().parent / ".runtime"))
    args = parser.parse_args()

    runner = SmokeRunner(
        base_url=args.base_url,
        mode=args.mode,
        runtime_dir=Path(args.runtime_dir),
    )
    return runner.run_all()


if __name__ == "__main__":
    sys.exit(main())
