"""Unit & integration tests for NativeAgentDriver (UDS + HTTP) and control_available decoupling."""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from app.gateway_driver import NativeAgentDriver, create_gateway_driver
from app.routers.subscriptions import _make_auto_publish_callback
from app.validator import run_validation_pipeline


class _MockGatewayCtlState:
    def __init__(self, expected_token: str) -> None:
        self.expected_token = expected_token
        self.validate_mode = "ok"  # ok | fail
        self.apply_mode = "ok"  # ok | conflict | invalid | rollback
        self.rollback_available = True
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []


def _make_handler_class(state: _MockGatewayCtlState, *, is_uds: bool):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self, allow_healthz: bool = False) -> bool:
            if allow_healthz and is_uds:
                return True
            auth = (self.headers.get("Authorization") or "").strip()
            if auth != f"Bearer {state.expected_token}":
                self._send_json(401, {"ok": False, "error": f"unauthorized for {auth}"})
                return False
            return True

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return None
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/v1/healthz":
                if not self._check_auth(allow_healthz=True):
                    return
                state.calls.append(("GET", parsed.path, None))
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "status": "ready",
                        "singbox": {
                            "running": True,
                            "pid": 1234,
                            "uptime_sec": 42,
                            "restarts": 0,
                            "clash_api_ready": True,
                        },
                        "last_apply": {"at": "2026-01-01T00:00:00Z", "ok": True, "commit_sha": "abc1234", "rolled_back": False},
                    },
                )
                return

            if not self._check_auth():
                return

            state.calls.append(("GET", parsed.path, None))
            if parsed.path == "/v1/info":
                self._send_json(
                    200,
                    {
                        "agent_version": "0.2.0",
                        "arch": "arm64",
                        "network_mode": "pbr_return",
                        "proxy_engine": "tproxy",
                        "singbox": {
                            "version": "1.12.25",
                            "raw": "sing-box version 1.12.25",
                            "tags": ["with_quic", "with_clash_api"],
                            "capabilities": {"profile": "v1.12", "rule_actions": True, "typed_dns": True},
                        },
                        "active_config": {
                            "path": "/var/lib/policygate-gateway/config.json",
                            "sha256": "deadbeef",
                            "commit_sha": "abc1234",
                            "lkg_available": True,
                            "overlay": {
                                "tproxy_port": 7895,
                                "dns_port": 1053,
                                "mixed_port": 7890,
                                "clash_api_listen": "127.0.0.1:9095",
                                "clash_api_secret_set": True,
                                "cache_file_path": "/var/lib/policygate-gateway/cache.db",
                            },
                        },
                    },
                )
            elif parsed.path == "/v1/logs":
                qs = parse_qs(parsed.query)
                tail = int((qs.get("tail") or ["10"])[0])
                entries = [
                    {"timestamp": "2026-01-01T00:00:01Z", "source": "agent", "level": "info", "message": "boot complete"},
                    {"timestamp": "2026-01-01T00:00:02Z", "source": "singbox", "level": "warn", "message": "node down: demo"},
                ]
                self._send_json(200, {"ok": True, "count": len(entries[:tail]), "entries": entries[:tail]})
            elif parsed.path == "/v1/diagnostics":
                self._send_json(
                    200,
                    {
                        "network_mode": "pbr_return",
                        "proxy_engine": "tproxy",
                        "sysctls": {"ip_forward": 1, "rp_filter_all": 0, "send_redirects_all": 0},
                        "pbr_return": {
                            "status": "ok",
                            "summary": "detected nftables policygate_pbr table and 1 policy routing rule(s)",
                            "table_present": True,
                            "policy_ip_rules": ["2000: from all fwmark 0x1000/0x1000 lookup 90"],
                            "table_preview": ["table inet policygate_pbr {"],
                            "packet_counters": {"prerouting_orig": 100, "dstnat_dns53": 5, "output_reply": 95},
                        },
                        "dataplane": {
                            "status": "ok",
                            "tproxy_table_present": True,
                            "tproxy_rule_present": True,
                            "tproxy_packets": 400,
                            "tun_iface_up": False,
                        },
                        "dns_inbound": {"port": 1053, "listening": True},
                    },
                )
            else:
                self._send_json(404, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            parsed = urlparse(self.path)
            body = self._read_json()
            state.calls.append(("POST", parsed.path, body))

            if parsed.path in ("/v1/validate", "/v1/config/check"):
                if state.validate_mode == "ok":
                    self._send_json(
                        200,
                        {"ok": True, "singbox_version": "1.12.25", "duration_ms": 12, "warnings": [], "error": None},
                    )
                else:
                    self._send_json(
                        200,
                        {
                            "ok": False,
                            "singbox_version": "1.12.25",
                            "duration_ms": 15,
                            "warnings": [],
                            "error": f"invalid field with {state.expected_token}",
                        },
                    )
            elif parsed.path == "/v1/apply":
                if state.apply_mode == "ok":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "applied": True,
                            "rolled_back": False,
                            "active_sha256": "112233",
                            "pid": 4321,
                            "duration_ms": 80,
                            "error": None,
                        },
                    )
                elif state.apply_mode == "conflict":
                    self._send_json(409, {"ok": False, "error": "another apply in progress"})
                elif state.apply_mode == "invalid":
                    self._send_json(422, {"ok": False, "applied": False, "rolled_back": False, "error": "syntax error"})
                elif state.apply_mode == "rollback":
                    self._send_json(
                        500,
                        {
                            "ok": False,
                            "applied": False,
                            "rolled_back": True,
                            "active_sha256": "prevsha",
                            "pid": 1234,
                            "duration_ms": 1200,
                            "error": f"clash API timeout ({state.expected_token})",
                        },
                    )
            elif parsed.path == "/v1/reload":
                self._send_json(200, {"ok": True, "applied": True, "rolled_back": False, "pid": 5555, "error": None})
            elif parsed.path == "/v1/rollback":
                if state.rollback_available:
                    self._send_json(200, {"ok": True, "applied": True, "rolled_back": True, "pid": 1234, "error": None})
                else:
                    self._send_json(404, {"ok": False, "error": "no LKG backup"})
            else:
                self._send_json(404, {"ok": False, "error": "not found"})

    return _Handler


class _ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


@pytest.fixture()
def uds_gateway_ctl():
    sock_dir = tempfile.mkdtemp(prefix="pg-uds-", dir="/tmp")
    sock_path = os.path.join(sock_dir, "ctl.sock")
    token = "uds-super-secret-token-789"
    state = _MockGatewayCtlState(token)
    server = _ThreadingUnixHTTPServer(sock_path, _make_handler_class(state, is_uds=True))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield sock_path, token, state
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(sock_dir, ignore_errors=True)


@pytest.fixture()
def http_gateway_ctl():
    token = "http-super-secret-token-456"
    state = _MockGatewayCtlState(token)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler_class(state, is_uds=False))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", token, state
    finally:
        server.shutdown()
        server.server_close()


def test_native_agent_driver_full_lifecycle_over_uds(uds_gateway_ctl, tmp_path):
    sock_path, token, state = uds_gateway_ctl
    tok_file = tmp_path / "token"
    tok_file.write_text(f"{token}\n", encoding="utf-8")

    drv = NativeAgentDriver(
        base_url="http://127.0.0.1:9095",
        control_socket=sock_path,
        control_token_file=str(tok_file),
    )
    assert drv.ssh_available is False
    assert drv.control_available is True
    meta = drv.metadata()
    assert meta["control_available"] is True
    assert meta["control_token_configured"] is True

    # Health & Info
    health = drv.get_gateway_health()
    assert health["ok"] is True
    assert health["singbox"]["pid"] == 1234

    info = drv.get_gateway_info()
    assert info["ok"] is True
    assert info["singbox"]["version"] == "1.12.25"
    assert info["active_config"]["overlay"]["tproxy_port"] == 7895

    # Validate OK and Fail (with token redaction!)
    st, msg = drv.validate_remote_config('{"outbounds":[],"route":{}}')
    assert st == "ok"
    assert "1.12.25" in msg

    state.validate_mode = "fail"
    st_err, msg_err = drv.validate_remote_config('{"bad":true}')
    assert st_err == "error"
    assert token not in msg_err
    assert "***" in msg_err
    state.validate_mode = "ok"

    # Apply OK / 409 / 422 / 500 Auto-Rollback
    ok, detail = drv.apply_config('{"outbounds":[],"route":{}}', commit_sha="abc1234")
    assert ok is True
    assert "4321" in detail

    state.apply_mode = "conflict"
    ok, detail = drv.apply_config("{}")
    assert ok is False
    assert "409" in detail

    state.apply_mode = "invalid"
    ok, detail = drv.apply_config("{}")
    assert ok is False
    assert "预检" in detail

    state.apply_mode = "rollback"
    ok, detail = drv.apply_config("{}")
    assert ok is False
    assert "回滚" in detail
    assert token not in detail
    state.apply_mode = "ok"

    # Reload & Rollback
    ok, detail = drv.reload_gateway()
    assert ok is True
    assert "5555" in detail

    ok, detail = drv.rollback_gateway()
    assert ok is True
    assert "LKG" in detail

    state.rollback_available = False
    ok, detail = drv.rollback_gateway()
    assert ok is False
    assert "LKG" in detail

    # Logs (newest first)
    logs = drv.get_failover_logs(limit=10)
    assert len(logs) == 2
    assert logs[0]["source"] == "singbox"
    assert "node down" in logs[0]["message"]

    # Diagnostics / PBR return
    diag = drv.probe_pbr_return()
    assert diag["status"] == "ok"
    assert diag["details"]["pbr_return_table_present"] is True
    assert diag["details"]["dataplane"]["tproxy_table_present"] is True
    assert diag["details"]["dns_inbound"]["listening"] is True


def test_native_agent_driver_http_channel_and_auth_redaction(http_gateway_ctl):
    base_ctl_url, token, _state = http_gateway_ctl

    # Wrong token must fail cleanly without leaking the token string
    wrong_tok = "wrong-token-do-not-leak-999"
    bad_drv = NativeAgentDriver(
        base_url="http://127.0.0.1:9095",
        control_url=base_ctl_url,
        control_token=wrong_tok,
    )
    st, msg = bad_drv.validate_remote_config("{}")
    assert st == "error"
    assert "鉴权失败" in msg
    assert wrong_tok not in msg

    ok, msg = bad_drv.apply_config("{}")
    assert ok is False
    assert "鉴权失败" in msg
    assert wrong_tok not in msg

    diag = bad_drv.probe_pbr_return()
    assert diag["status"] == "error"
    assert wrong_tok not in diag["summary"]

    # Valid token over HTTP succeeds
    good_drv = NativeAgentDriver(
        base_url="http://127.0.0.1:9095",
        control_url=base_ctl_url,
        control_token=token,
    )
    info = good_drv.get_gateway_info()
    assert info["ok"] is True
    assert info["network_mode"] == "pbr_return"
    ok, _ = good_drv.apply_config('{"outbounds":[],"route":{}}', commit_sha="http-sha")
    assert ok is True


def test_validator_and_subscriptions_decoupled_from_ssh_available(test_env, uds_gateway_ctl):
    sock_path, token, state = uds_gateway_ctl
    app = test_env["app"]
    store = app.state.store
    renderer = app.state.renderer
    settings = app.state.settings

    native_drv = NativeAgentDriver(
        base_url="http://127.0.0.1:9095",
        control_socket=sock_path,
        control_token=token,
        store=store,
    )
    assert native_drv.ssh_available is False
    assert native_drv.control_available is True

    # 1. Validation & Apply pipeline runs validate_remote_config + apply_config even though ssh_available is False
    async def _run_pipeline():
        final = None
        async for ev, data in run_validation_pipeline(
            store,
            renderer,
            settings,
            apply=True,
            message="Native gateway publish",
            check_remote=False,
            check_router=True,
            reload_gateway=True,
            gateway_driver=native_drv,
        ):
            if ev == "result":
                final = data
        return final

    result = asyncio.run(_run_pipeline())
    assert result is not None
    assert result["passed"] is True
    assert result["applied"] is True
    assert result["gateway_reloaded"] is True
    assert result["momo_reloaded"] is True
    called_paths = [p for _m, p, _b in state.calls]
    assert "/v1/validate" in called_paths
    assert "/v1/apply" in called_paths

    # 2. External subscription auto-publish callback uses control_available (not ssh_available)
    app.state.gateway_driver = native_drv
    client = test_env["client"]
    r_qa = client.post(
        "/api/policy/quick-add",
        json={"mode": "merge_group", "group_tag": "user-us", "domain": "native-autopub.example.com"},
    )
    assert r_qa.status_code == 200

    state.calls.clear()
    cb = _make_auto_publish_callback(app.state)
    sub_res = asyncio.run(cb({"id": "sub-1", "name": "Test Sub"}))
    assert sub_res is not None
    assert sub_res["passed"] is True
    assert sub_res["applied"] is True
    assert sub_res["gateway_reloaded"] is True
    cb_paths = [p for _m, p, _b in state.calls]
    assert "/v1/validate" in cb_paths
    assert "/v1/apply" in cb_paths

    # 3. /api/publish/apply accepts neutral reload_gateway field and invokes NativeAgentDriver
    r_qa2 = client.post(
        "/api/policy/quick-add",
        json={"mode": "merge_group", "group_tag": "user-us", "domain": "native-publish-api.example.com"},
    )
    assert r_qa2.status_code == 200
    state.calls.clear()
    r_apply = client.post(
        "/api/publish/apply",
        json={"message": "Native API apply", "check_remote": False, "check_router": True, "reload_gateway": True},
    )
    assert r_apply.status_code == 200
    assert '"gateway_reloaded": true' in r_apply.text
    assert "/v1/apply" in [p for _m, p, _b in state.calls]

    # 4. /api/status reports control_available=True and ssh_available=False
    resp = client.get("/api/status")
    assert resp.status_code == 200
    status_data = resp.json()
    assert status_data["gateway"]["driver_name"] == "native_agent"
    assert status_data["gateway"]["ssh_available"] is False
    assert status_data["gateway"]["control_available"] is True
    assert status_data["capabilities"]["gateway_control_available"] is True
