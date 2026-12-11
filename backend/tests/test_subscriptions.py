"""Comprehensive unit & API tests for External Subscriptions (外部订阅) pipeline."""
from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest

from app.subscriptions import (
    DEFAULT_EXCLUDE_REGEX,
    deduplicate_outbounds,
    filter_and_prefix_outbounds,
    mask_subscription_url,
    parse_subscription_content,
    parse_userinfo_header,
    redact_url_secrets,
)

SAMPLE_CLASH_YAML = """
proxies:
  - name: "剩余流量：450.2 GB"
    type: trojan
    server: info.sub.test
    port: 443
    password: info-password
  - name: "到期时间：2027-01-01"
    type: trojan
    server: info.sub.test
    port: 443
    password: info-password
  - name: "🇭🇰 香港 01"
    type: trojan
    server: hk01.sub.test
    port: 443
    password: secret-hk01-password
    sni: hk01.sub.test
  - name: "🇯🇵 日本 Hy2"
    type: hysteria2
    server: jp-hy2.sub.test
    port: 443
    password: secret-jp-hy2-password
    sni: jp-hy2.sub.test
  - name: "🇸🇬 新加坡 TUIC"
    type: tuic
    server: sg-tuic.sub.test
    port: 8443
    uuid: 11111111-2222-3333-4444-555555555555
    password: secret-sg-tuic-password
    sni: sg-tuic.sub.test
    congestion-controller: bbr
  - name: "🇺🇲 美国 AnyTLS"
    type: anytls
    server: us-any.sub.test
    port: 443
    password: secret-us-any-password
    sni: us-any.sub.test
  - name: "旧版 SSR 节点"
    type: ssr
    server: ssr.sub.test
    port: 443
"""

SAMPLE_SINGBOX_JSON = json.dumps({
    "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "selector", "tag": "proxy", "outbounds": ["🇭🇰 香港 JSON"]},
        {
            "type": "hysteria2",
            "tag": "🇭🇰 香港 JSON",
            "server": "hk-json.sub.test",
            "server_port": 443,
            "password": "secret-json-pass",
            "tls": {"enabled": True, "server_name": "hk-json.sub.test"},
        },
        {"type": "unsupported_proto", "tag": "bad", "server": "x.test", "server_port": 443},
    ]
})

SAMPLE_BASE64_URIS = base64.b64encode(
    "\n".join([
        "trojan://secret-uri-pw@hk-uri.sub.test:443?sni=hk-uri.sub.test#🇭🇰 香港 URI",
        "hy2://secret-hy2-pw@jp-uri.sub.test:443?sni=jp-uri.sub.test#🇯🇵 日本 URI",
        "ssr://unsupported-scheme-data",
    ]).encode("utf-8")
).decode("ascii")


def test_parse_three_formats_and_userinfo_and_redaction():
    # 1. Clash YAML
    p_clash = parse_subscription_content(SAMPLE_CLASH_YAML)
    assert p_clash["format"] == "clash_yaml"
    assert len(p_clash["outbounds"]) == 6
    assert p_clash["skipped_unsupported"] == 1

    kept, filtered_out, proto_counts = filter_and_prefix_outbounds(
        p_clash["outbounds"],
        exclude_regex=DEFAULT_EXCLUDE_REGEX,
        name_prefix="[订阅A] ",
    )
    assert filtered_out == 2  # 剩余流量 & 到期时间 excluded
    assert len(kept) == 4
    assert all(ob["tag"].startswith("[订阅A] ") for ob in kept)
    assert proto_counts == {"trojan": 1, "hysteria2": 1, "tuic": 1, "anytls": 1}

    # Include regex filtering
    kept_hk, _, _ = filter_and_prefix_outbounds(
        p_clash["outbounds"],
        exclude_regex=DEFAULT_EXCLUDE_REGEX,
        include_regex="香港|日本",
    )
    assert [ob["tag"] for ob in kept_hk] == ["🇭🇰 香港 01", "🇯🇵 日本 Hy2"]

    # 2. sing-box JSON (skips direct/selector, records unsupported)
    p_json = parse_subscription_content(SAMPLE_SINGBOX_JSON)
    assert p_json["format"] == "singbox_json"
    assert [ob["tag"] for ob in p_json["outbounds"]] == ["🇭🇰 香港 JSON"]
    assert p_json["skipped_unsupported"] == 1

    # 3. Base64 URI list
    p_uri = parse_subscription_content(SAMPLE_BASE64_URIS)
    assert p_uri["format"] == "uri_list"
    assert [ob["tag"] for ob in p_uri["outbounds"]] == ["🇭🇰 香港 URI", "🇯🇵 日本 URI"]
    assert p_uri["skipped_unsupported"] == 1

    # 4. Subscription-Userinfo header
    ui = parse_userinfo_header("upload=1073741824; download=2147483648; total=107374182400; expire=1893456000")
    assert ui == {
        "upload": 1073741824,
        "download": 2147483648,
        "total": 107374182400,
        "expire": 1893456000,
    }

    # 5. URL masking & error redaction
    raw_url = "https://sub.provider.example/api/v1/subscribe?token=SUPER_SECRET_TOKEN_999"
    assert mask_subscription_url(raw_url) == "https://sub.provider.example/***"
    redacted = redact_url_secrets(f"Failed to connect to {raw_url} with token=SUPER_SECRET_TOKEN_999", raw_url)
    assert "SUPER_SECRET_TOKEN_999" not in redacted
    assert "https://sub.provider.example/***" in redacted


def test_subscriptions_api_crud_sync_merge_secrets_isolation_and_drift(test_env, monkeypatch):
    client = test_env["client"]
    app = test_env["app"]
    svc = app.state.subscriptions
    store = app.state.store
    collector = app.state.traffic_collector
    vps_monitor = app.state.vps_monitor

    # First publish baseline so we can test nodes_fingerprint drift!
    pub_resp = client.post(
        "/api/publish/apply",
        json={"message": "Baseline", "check_remote": False, "check_router": False, "reload_momo": False},
    )
    assert pub_resp.status_code == 200
    assert client.get("/api/status").json()["dirty"] is False

    secret_token = "TOP_SECRET_SUB_TOKEN_ABC123"
    secret_url = f"https://sub.provider.test/link?token={secret_token}"

    fetch_state = {"body": SAMPLE_CLASH_YAML, "fail": False}

    async def fake_fetch(url: str, *, user_agent: str, use_proxy: bool):
        assert url == secret_url
        if fetch_state["fail"]:
            raise RuntimeError(f"Connect timeout for {url}")
        return fetch_state["body"], {
            "subscription-userinfo": "upload=100; download=400; total=10000; expire=1893456000"
        }

    monkeypatch.setattr(svc, "_fetch_remote", fake_fetch)

    # 1. Create subscription with sync_now=True
    r_create = client.post(
        "/api/subscriptions",
        json={
            "name": "主订阅",
            "url": secret_url,
            "name_prefix": "[A] ",
            "tier": "bulk",
            "tags": ["iepl"],
            "sync_now": True,
        },
    )
    assert r_create.status_code == 200
    body = r_create.json()
    sub = body["subscription"]
    sub_id = sub["id"]
    assert sub["name"] == "主订阅"
    assert sub["url_masked"] == "https://sub.provider.test/***"
    assert sub["has_url"] is True
    assert sub["enabled_count"] == 4
    assert sub["filtered_out_count"] == 2
    assert sub["skipped_unsupported_count"] == 1
    assert sub["userinfo"]["total"] == 10000
    assert secret_token not in json.dumps(body)
    assert "secret-hk01-password" not in json.dumps(body)

    # Verify strict 0600 permissions & secret isolation
    subs_file = Path(test_env["secrets_dir"]) / "subscriptions.json"
    cache_file = Path(test_env["secrets_dir"]) / "subscriptions_cache" / f"{sub_id}.json"
    meta_file = Path(test_env["data_dir"]) / "cache" / "subscriptions_meta.json"
    assert stat.S_IMODE(os.stat(subs_file).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(cache_file).st_mode) == 0o600
    assert secret_token not in meta_file.read_text(encoding="utf-8")
    assert "secret-hk01-password" not in meta_file.read_text(encoding="utf-8")

    # 2. Verify nodes_fingerprint drift detected!
    assert store.is_nodes_dirty() is True
    assert client.get("/api/status").json()["dirty"] is True

    # 3. Verify unified merge into PolicyStore.get_enabled_outbounds() & deterministic dedup
    outbounds = store.get_enabled_outbounds()
    tags = [ob["tag"] for ob in outbounds]
    assert "[A] 🇭🇰 香港 01" in tags
    assert "[A] 🇯🇵 日本 Hy2" in tags
    assert "[A] 🇸🇬 新加坡 TUIC" in tags
    assert "[A] 🇺🇲 美国 AnyTLS" in tags
    assert len(tags) == len(set(tags))

    # 4. Verify TrafficCollector._build_node_classification includes subscription tier + sub:<slug> tag
    _, node_meta, available_tags = collector._build_node_classification(vps_monitor)
    assert "[A] 🇭🇰 香港 01" in node_meta
    assert node_meta["[A] 🇭🇰 香港 01"]["tier"] == "bulk"
    assert "iepl" in node_meta["[A] 🇭🇰 香港 01"]["tags"]
    assert any(t.startswith("sub:") for t in node_meta["[A] 🇭🇰 香港 01"]["tags"])
    assert any(t.startswith("sub:") for t in available_tags)

    # 5. Preview nodes endpoint returns compat badges + matched regions, ZERO credentials
    r_prev = client.get(f"/api/subscriptions/{sub_id}/nodes")
    assert r_prev.status_code == 200
    prev_data = r_prev.json()
    assert prev_data["total"] == 4
    dumped_prev = json.dumps(prev_data)
    assert "secret-hk01-password" not in dumped_prev
    assert "secret-sg-tuic-password" not in dumped_prev
    hk_node = next(n for n in prev_data["nodes"] if "香港 01" in n["tag"])
    assert "🇭🇰 香港" in hk_node["matched_regions"]
    assert hk_node["client_compat"] == {"singbox": True, "clash": True, "surge": True}
    tuic_node = next(n for n in prev_data["nodes"] if "TUIC" in n["tag"])
    assert tuic_node["client_compat"] == {"singbox": True, "clash": True, "surge": False}

    # 6. PUT leaving url empty preserves existing secret URL
    r_upd = client.put(
        f"/api/subscriptions/{sub_id}",
        json={"name": "主订阅-改名", "url": "", "auto_publish": True},
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["subscription"]["name"] == "主订阅-改名"
    assert svc.get_subscription_raw(sub_id)["url"] == secret_url

    # 7. Sync with changed content & auto_publish=True triggers atomic publish automatically!
    fetch_state["body"] = SAMPLE_BASE64_URIS
    r_sync = client.post(f"/api/subscriptions/{sub_id}/sync")
    assert r_sync.status_code == 200
    sync_data = r_sync.json()
    assert sync_data["ok"] is True
    assert sync_data["changed"] is True
    assert sync_data["auto_published"] is True
    assert client.get("/api/status").json()["dirty"] is False

    # 8. Sync failure redacts secret URL from last_error
    fetch_state["fail"] = True
    r_fail = client.post(f"/api/subscriptions/{sub_id}/sync")
    assert r_fail.status_code == 200
    fail_data = r_fail.json()
    assert fail_data["ok"] is False
    assert secret_token not in json.dumps(fail_data)
    assert "https://sub.provider.test/***" in (fail_data["error"] or "")

    # 9. Delete removes config + cache file
    r_del = client.delete(f"/api/subscriptions/{sub_id}")
    assert r_del.status_code == 200
    assert not cache_file.exists()
    assert client.get("/api/subscriptions").json()["subscriptions"] == []


def test_detour_rewriting_on_dedup_prefix_filter_and_cross_source_merge(test_env):
    # 1. sing-box JSON import normalizes / strips invalid or DIRECT detours
    sb_payload = json.dumps({
        "outbounds": [
            {"type": "trojan", "tag": "HK-Relay", "server": "hk.test", "server_port": 443, "password": "p", "detour": "DIRECT"},
            {"type": "trojan", "tag": "HK-Bad", "server": "hk2.test", "server_port": 443, "password": "p", "detour": "🇭🇰 香港, skip-cert-verify=true"},
            {"type": "trojan", "tag": "US-Exit", "server": "us.test", "server_port": 443, "password": "p", "detour": "  HK-Relay  "},
        ]
    })
    parsed = parse_subscription_content(sb_payload)
    by_tag = {o["tag"]: o for o in parsed["outbounds"]}
    assert "detour" not in by_tag["HK-Relay"]
    assert "detour" not in by_tag["HK-Bad"]
    assert by_tag["US-Exit"]["detour"] == "HK-Relay"

    # 2. deduplicate_outbounds preserves intra-batch detour alignment without touching policy groups
    deduped = deduplicate_outbounds(
        [
            {"type": "trojan", "tag": "HK-Relay", "server": "a.test", "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "HK-Relay", "server": "b.test", "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "HK-Relay #2", "server": "c.test", "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "US-To-Second", "server": "d.test", "server_port": 443, "password": "p", "detour": "HK-Relay #2"},
            {"type": "trojan", "tag": "SG-To-Group", "server": "e.test", "server_port": 443, "password": "p", "detour": "🇭🇰 香港"},
        ]
    )
    d_by_tag = {o["tag"]: o for o in deduped}
    assert "HK-Relay #2 #2" in d_by_tag
    assert d_by_tag["US-To-Second"]["detour"] == "HK-Relay #2 #2"
    assert d_by_tag["SG-To-Group"]["detour"] == "🇭🇰 香港"

    # 3. filter_and_prefix_outbounds rewrites intra-sub node detours, leaves groups unprefixed,
    #    and drops landing nodes whose upstream was filtered out in the same subscription
    raw_sub = [
        {"type": "trojan", "tag": "HK-Relay", "server": "hk.test", "server_port": 443, "password": "p"},
        {"type": "trojan", "tag": "维护-Relay", "server": "m.test", "server_port": 443, "password": "p"},
        {"type": "trojan", "tag": "US-Via-HK", "server": "us1.test", "server_port": 443, "password": "p", "detour": "HK-Relay"},
        {"type": "trojan", "tag": "US-Via-Dropped", "server": "us2.test", "server_port": 443, "password": "p", "detour": "维护-Relay"},
        {"type": "trojan", "tag": "US-Via-Cascade", "server": "us3.test", "server_port": 443, "password": "p", "detour": "US-Via-Dropped"},
        {"type": "trojan", "tag": "SG-Via-Group", "server": "sg.test", "server_port": 443, "password": "p", "detour": "🇭🇰 香港"},
    ]
    kept, filtered_out, proto_counts = filter_and_prefix_outbounds(
        raw_sub,
        exclude_regex=DEFAULT_EXCLUDE_REGEX,
        name_prefix="[SubA] ",
    )
    assert filtered_out == 3  # 维护-Relay + US-Via-Dropped + US-Via-Cascade
    assert proto_counts == {"trojan": 3}
    k_by_tag = {o["tag"]: o for o in kept}
    assert set(k_by_tag.keys()) == {"[SubA] HK-Relay", "[SubA] US-Via-HK", "[SubA] SG-Via-Group"}
    assert k_by_tag["[SubA] US-Via-HK"]["detour"] == "[SubA] HK-Relay"
    assert k_by_tag["[SubA] SG-Via-Group"]["detour"] == "🇭🇰 香港"

    # 4. PolicyStore.load_all_node_records rewrites same-source detour when cross-source dedup renames tag to 'X #2'
    app = test_env["app"]
    store = app.state.store
    svc = app.state.subscriptions

    store.save_nodes([
        {
            "id": "manual-1",
            "enabled": True,
            "outbound": {"type": "trojan", "tag": "HK-Relay", "server": "manual-hk.test", "server_port": 443, "password": "p"},
            "note": "",
            "tier": "standard",
            "tags": [],
        },
        {
            "id": "manual-2",
            "enabled": True,
            "outbound": {"type": "trojan", "tag": "Manual-Exit", "server": "manual-us.test", "server_port": 443, "password": "p", "detour": "HK-Relay"},
            "note": "",
            "tier": "standard",
            "tags": [],
        },
    ])

    created_sub = svc.create_subscription({
        "name": "OverlapSub",
        "url": "https://overlap.example.test/sub",
        "enabled": True,
    })
    sub_id = created_sub["id"]
    svc.save_cached_outbounds(sub_id, [
        {"type": "trojan", "tag": "HK-Relay", "server": "sub-hk.test", "server_port": 443, "password": "p"},
        {"type": "trojan", "tag": "Sub-Exit", "server": "sub-us.test", "server_port": 443, "password": "p", "detour": "HK-Relay"},
        {"type": "trojan", "tag": "Sub-Group-Exit", "server": "sub-sg.test", "server_port": 443, "password": "p", "detour": "🇭🇰 香港"},
    ])

    merged = store.get_enabled_outbounds()
    m_by_tag = {o["tag"]: o for o in merged}
    assert m_by_tag["Manual-Exit"]["detour"] == "HK-Relay"
    assert "HK-Relay #2" in m_by_tag
    assert m_by_tag["Sub-Exit"]["detour"] == "HK-Relay #2"
    assert m_by_tag["Sub-Group-Exit"]["detour"] == "🇭🇰 香港"
