import test from "node:test";
import assert from "node:assert/strict";

import {
  buildOverviewSafetyBanner,
  createStatusRefreshGuard,
  endpointsMismatch,
  evaluateGatewayTestFeedback,
  formatEscapeHatchKindLabel,
  formatEscapeHatchUpstreams,
  formatMissingEnvFields,
  formatNativeProbeFlash,
  formatPoolEntrySafetyBadge,
  formatTopbarSafetyIndicator,
  listEscapeHatchUpstreams,
  mergeRefreshedStatus,
  normalizeGatewaySafety,
  resolveGatewaySafetyMode,
  resolveNativeCardSafety,
  resolveOverviewGatewaySafety,
  shouldSuppressOverviewOfflineBanner,
} from "../src/utils/gatewaySafety.ts";
import {
  RESCUE_30S_CARD,
  ROUTER_FAIL_OPEN_GUIDE,
  ROUTER_GUIDES,
  deriveGuideNetworkInfo,
  getRouterFailOpenNote,
  renderGuideTemplate,
} from "../src/utils/networkingGuideData.ts";

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("normal state and legacy backends omitting gateway_safety produce zero topbar or overview alerts", () => {
  for (const input of [
    undefined,
    null,
    {},
    { lkg_env_fallback: false, escape_hatch: false },
  ]) {
    assert.equal(resolveGatewaySafetyMode(normalizeGatewaySafety(input)), "normal");
    assert.equal(formatTopbarSafetyIndicator(input), null);
    assert.equal(buildOverviewSafetyBanner(input), null);
  }

  const cardNormal = resolveNativeCardSafety({
    gatewaySafety: { lkg_env_fallback: false, escape_hatch: false },
    singboxVersion: "1.14.9",
  });
  assert.equal(cardNormal.mode, "normal");
  assert.equal(cardNormal.badgeLabel, null);
  assert.equal(cardNormal.headline, "内置原生 sing-box 网关已就绪（sing-box 1.14.9）");

  const cardLegacy = resolveNativeCardSafety({
    gatewaySafety: undefined,
    health: { ok: true, status: "ready" },
    singboxVersion: "1.14.9",
  });
  assert.equal(cardLegacy.mode, "normal");
  assert.equal(cardLegacy.badgeLabel, null);
  assert.equal(cardLegacy.dnsRunning, null);
});

test("escape_hatch strictly takes priority over lkg_env_fallback across topbar, overview, card, and pool", () => {
  const combined = {
    lkg_env_fallback: true,
    lkg_env_missing_fields: ["GATEWAY_PBR_GW", "GATEWAY_TRANSIT_IFACE"],
    lkg_env_saved_at: "2027-01-01T12:00:00Z",
    escape_hatch: true,
    escape_hatch_kind: "dataplane",
    escape_hatch_reason: "dataplane hook apply failed: transit interface not found",
    escape_hatch_since: "2027-01-02T01:02:03Z",
    escape_hatch_upstreams: ["223.5.5.5:53", "119.29.29.29:53"],
  };

  assert.equal(resolveGatewaySafetyMode(combined), "escape_hatch");

  const pill = formatTopbarSafetyIndicator(combined);
  assert.ok(pill);
  assert.equal(pill.visible, true);
  assert.equal(pill.mode, "escape_hatch");
  assert.equal(pill.tone, "critical");
  assert.equal(pill.label, "逃生舱 DNS");
  assert.equal(pill.compactLabel, "逃生舱");
  assert.ok(pill.title.includes("223.5.5.5:53 · 119.29.29.29:53"));
  assert.ok(pill.title.includes("查看 30 秒急救卡"));

  const banner = buildOverviewSafetyBanner(combined);
  assert.ok(banner);
  assert.equal(banner.mode, "escape_hatch");
  assert.equal(banner.tone, "critical");
  assert.equal(banner.kindLabel, "数据面路由");
  assert.equal(banner.reason, "dataplane hook apply failed: transit interface not found");
  assert.deepEqual(banner.upstreams, ["223.5.5.5:53", "119.29.29.29:53"]);
  assert.equal(banner.upstreamsText, "223.5.5.5:53 · 119.29.29.29:53");
  assert.equal(banner.alsoLkgFallback, true);
  assert.deepEqual(banner.missingFields, ["GATEWAY_PBR_GW", "GATEWAY_TRANSIT_IFACE"]);

  const card = resolveNativeCardSafety({
    gatewaySafety: combined,
    health: { ok: false, status: "escape_hatch", dns_running: true },
    singboxVersion: "1.14.9",
  });
  assert.equal(card.mode, "escape_hatch");
  assert.equal(card.badgeLabel, "逃生舱 DNS");
  assert.equal(card.dnsRunning, true);
  assert.equal(card.kindLabel, "数据面路由");
  assert.deepEqual(card.missingFields, ["GATEWAY_PBR_GW", "GATEWAY_TRANSIT_IFACE"]);

  const poolBadge = formatPoolEntrySafetyBadge({
    reachable: true,
    singbox_running: false,
    singbox_version: "1.14.9",
    config_sha256: "",
    dns_enabled: true,
    dns_rewrites_sha256: "",
    dns_upstreams_sha256: "",
    clash_reachable: false,
    last_checked_at: "2027-01-02T01:02:03Z",
    last_error: "逃生舱 DNS 已启用",
    sync_state: "synced",
    gateway_safety: combined,
    escape_hatch: true,
    lkg_env_fallback: true,
  });
  assert.ok(poolBadge);
  assert.equal(poolBadge.mode, "escape_hatch");
  assert.equal(poolBadge.label, "逃生舱 DNS");
});

test("lkg_env_fallback renders amber alerts with deduplicated missing fields when escape_hatch is false", () => {
  const fallbackOnly = {
    lkg_env_fallback: true,
    lkg_env_missing_fields: [" GATEWAY_PBR_GW ", "GATEWAY_TRANSIT_IFACE", "GATEWAY_PBR_GW", ""],
    lkg_env_saved_at: "2027-01-01T12:00:00Z",
    escape_hatch: false,
  };

  assert.equal(resolveGatewaySafetyMode(fallbackOnly), "lkg_env_fallback");

  const pill = formatTopbarSafetyIndicator(fallbackOnly);
  assert.ok(pill);
  assert.equal(pill.mode, "lkg_env_fallback");
  assert.equal(pill.tone, "warning");
  assert.equal(pill.label, "环境兜底运行");
  assert.equal(pill.compactLabel, "环境兜底");
  assert.ok(pill.title.includes("GATEWAY_PBR_GW、GATEWAY_TRANSIT_IFACE"));

  const banner = buildOverviewSafetyBanner(fallbackOnly);
  assert.ok(banner);
  assert.equal(banner.mode, "lkg_env_fallback");
  assert.equal(banner.tone, "warning");
  assert.deepEqual(banner.missingFields, ["GATEWAY_PBR_GW", "GATEWAY_TRANSIT_IFACE"]);
  assert.equal(banner.savedAt, "2027-01-01T12:00:00Z");

  const card = resolveNativeCardSafety({
    gatewaySafety: null,
    health: {
      ok: true,
      status: "ready",
      dns_running: true,
      lkg_env_fallback: true,
      lkg_env_missing_fields: ["GATEWAY_LAN_IFACE"],
      escape_hatch: false,
    },
    singboxVersion: "1.14.9",
  });
  assert.equal(card.mode, "lkg_env_fallback");
  assert.equal(card.badgeLabel, "环境兜底");
  assert.deepEqual(card.missingFields, ["GATEWAY_LAN_IFACE"]);

  const poolBadge = formatPoolEntrySafetyBadge({
    reachable: true,
    singbox_running: true,
    singbox_version: "1.14.9",
    config_sha256: "abc",
    dns_enabled: true,
    dns_rewrites_sha256: "def",
    dns_upstreams_sha256: "ghi",
    clash_reachable: true,
    last_checked_at: "2027-01-02T01:02:03Z",
    last_error: "",
    sync_state: "synced",
    lkg_env_fallback: true,
    escape_hatch: false,
  });
  assert.ok(poolBadge);
  assert.equal(poolBadge.mode, "lkg_env_fallback");
  assert.equal(poolBadge.label, "环境兜底");
});

test("status refresh guard rejects out-of-order stale poll responses and clears omitted safety/topology fields", async () => {
  const guard = createStatusRefreshGuard();
  let state = {
    dirty: false,
    has_live: true,
    live: null,
    settings_generation: 1,
    capabilities: { node: false, mihomo: false, singbox: true, router_ssh_configured: false },
    gateway_network: { lan_gateway_ip: "192.168.10.254", lan_ip: "192.168.10.2" },
    gateway_safety: {
      lkg_env_fallback: false,
      escape_hatch: true,
      escape_hatch_reason: "stale poll",
    },
  };

  const poll2 = deferred();
  const refresh3 = deferred();

  const runStatusCall = async (reqPromise) => {
    const gen = guard.begin();
    const res = await reqPromise;
    if (guard.commit(gen)) {
      state = mergeRefreshedStatus(state, res);
      return true;
    }
    return false;
  };

  // Start slow poll #2 (stale escape hatch), then faster refresh #3 (recovered normal state).
  const p2 = runStatusCall(poll2.promise);
  const p3 = runStatusCall(refresh3.promise);

  refresh3.resolve({
    dirty: false,
    has_live: true,
    live: null,
    settings_generation: 2,
    capabilities: state.capabilities,
    gateway_safety: { lkg_env_fallback: false, escape_hatch: false },
    gateway_network: { lan_gateway_ip: "192.168.10.1", lan_ip: "192.168.10.2" },
  });
  assert.equal(await p3, true);
  assert.equal(state.gateway_safety?.escape_hatch, false);
  assert.equal(state.gateway_network?.lan_gateway_ip, "192.168.10.1");

  // Delayed poll #2 now resolves with stale escape_hatch=true; guard must drop it.
  poll2.resolve({
    dirty: false,
    has_live: true,
    live: null,
    settings_generation: 1,
    capabilities: state.capabilities,
    gateway_safety: { lkg_env_fallback: false, escape_hatch: true, escape_hatch_reason: "stale" },
    gateway_network: { lan_gateway_ip: "192.168.10.254", lan_ip: "192.168.10.2" },
  });
  assert.equal(await p2, false);
  assert.equal(state.gateway_safety?.escape_hatch, false);
  assert.equal(state.gateway_network?.lan_gateway_ip, "192.168.10.1");

  // Next successful response increments settings_generation and omits BOTH gateway_safety and gateway_network.
  const gen4 = guard.begin();
  assert.equal(guard.commit(gen4), true);
  state = mergeRefreshedStatus(state, {
    dirty: false,
    has_live: true,
    live: null,
    settings_generation: 3,
    capabilities: state.capabilities,
  });
  assert.equal(state.gateway_safety, null);
  assert.equal(state.gateway_network, undefined);
  assert.equal(state.settings_generation, 3);

  // Explicit invalidation blocks previously issued in-flight token.
  const gen5 = guard.begin();
  guard.invalidate();
  assert.equal(guard.commit(gen5), false);
});

test("HA cross-node failure and pool errors never hide standby offline banner behind primary escape hatch", () => {
  const primaryEscape = {
    lkg_env_fallback: false,
    escape_hatch: true,
    escape_hatch_kind: "dataplane",
    escape_hatch_reason: "primary transit missing",
    escape_hatch_upstreams: ["223.5.5.5:53"],
  };
  const primaryEntry = {
    id: "gw-primary",
    name: "主网关 A",
    driver: "native_agent",
    role: "primary",
    enabled: true,
    maintenance: false,
    transport: "uds",
    ctl_socket: "/run/policygate/gateway-ctl.sock",
    ctl_url: "",
    ctl_token_set: true,
    api_url: "http://127.0.0.1:9095",
    api_secret_set: true,
    created_at: "2027-01-01T00:00:00Z",
    ha_priority: 120,
    status: {
      reachable: true,
      singbox_running: false,
      singbox_version: "1.14.9",
      config_sha256: "",
      dns_enabled: true,
      dns_rewrites_sha256: "",
      dns_upstreams_sha256: "",
      clash_reachable: false,
      last_checked_at: "2027-01-02T01:02:03Z",
      last_error: "逃生舱 DNS 已启用",
      sync_state: "synced",
      gateway_safety: primaryEscape,
      escape_hatch: true,
      lkg_env_fallback: false,
    },
  };
  const standbyEntry = {
    ...primaryEntry,
    id: "gw-standby",
    name: "备用网关 B",
    role: "standby",
    transport: "http",
    ctl_socket: "",
    ctl_url: "http://192.168.1.3:9096",
    api_url: "http://192.168.1.3:9095",
    ha_priority: 100,
    status: {
      ...primaryEntry.status,
      gateway_safety: undefined,
      escape_hatch: undefined,
      lkg_env_fallback: undefined,
      last_error: "clash api refused",
    },
  };

  // Case 1: Initial /api/gateways failed (poolLoaded=false, poolFailed=true), active node B is Clash offline.
  const bOfflineOverview = { online: false, momo_api_url: "http://192.168.1.3:9095" };
  const safetyWhenPoolFailed = resolveOverviewGatewaySafety({
    primarySafety: primaryEscape,
    multiGateway: false,
    poolFailed: true,
    haStandbyHolding: false,
    selectedGateway: null,
    primaryApiUrl: "http://127.0.0.1:9095",
    overview: bOfflineOverview,
  });
  assert.equal(safetyWhenPoolFailed, null);
  assert.equal(
    shouldSuppressOverviewOfflineBanner({
      effectiveSafety: primaryEscape,
      multiGateway: false,
      admin: true,
      poolLoaded: false,
      poolFailed: true,
      primaryApiUrl: "http://127.0.0.1:9095",
      overview: bOfflineOverview,
      overviewScope: { explicitId: "", activeIdAtFetch: "" },
    }),
    false
  );

  // Case 2: Failover A->B, /api/gateways refresh failed keeping stale pool where A is still selected,
  // while /api/runtime/overview already returned B's endpoint and offline status.
  const safetyStalePool = resolveOverviewGatewaySafety({
    primarySafety: primaryEscape,
    multiGateway: true,
    poolFailed: true,
    haStandbyHolding: true,
    selectedGateway: primaryEntry,
    primaryApiUrl: "http://127.0.0.1:9095",
    overview: bOfflineOverview,
  });
  assert.equal(safetyStalePool, null);
  assert.equal(
    shouldSuppressOverviewOfflineBanner({
      effectiveSafety: primaryEscape,
      multiGateway: true,
      admin: true,
      poolLoaded: true,
      poolFailed: true,
      haStandbyHolding: true,
      selectedGateway: primaryEntry,
      overview: bOfflineOverview,
      overviewScope: { explicitId: "", activeIdAtFetch: "gw-primary" },
      activeTargetId: "gw-primary",
    }),
    false
  );

  // Case 3: Healthy 2-node pool — manual switch to B preserves B's offline banner; switch back to A suppresses duplicate.
  const safetyOnB = resolveOverviewGatewaySafety({
    primarySafety: primaryEscape,
    multiGateway: true,
    poolFailed: false,
    selectedGateway: standbyEntry,
    overview: bOfflineOverview,
  });
  assert.equal(safetyOnB, null);
  assert.equal(
    shouldSuppressOverviewOfflineBanner({
      effectiveSafety: safetyOnB,
      multiGateway: true,
      admin: true,
      poolLoaded: true,
      poolFailed: false,
      selectedGateway: standbyEntry,
      overview: bOfflineOverview,
      overviewScope: { explicitId: "gw-standby", activeIdAtFetch: "gw-standby" },
      activeTargetId: "gw-standby",
    }),
    false
  );

  const aOfflineOverview = { online: false, momo_api_url: "http://127.0.0.1:9095" };
  const safetyOnA = resolveOverviewGatewaySafety({
    primarySafety: primaryEscape,
    multiGateway: true,
    poolFailed: false,
    selectedGateway: primaryEntry,
    overview: aOfflineOverview,
  });
  assert.equal(resolveGatewaySafetyMode(safetyOnA), "escape_hatch");
  assert.equal(
    shouldSuppressOverviewOfflineBanner({
      effectiveSafety: safetyOnA,
      multiGateway: true,
      admin: true,
      poolLoaded: true,
      poolFailed: false,
      selectedGateway: primaryEntry,
      overview: aOfflineOverview,
      overviewScope: { explicitId: "gw-primary", activeIdAtFetch: "gw-primary" },
      activeTargetId: "gw-primary",
    }),
    true
  );

  // Case 4: Single-node healthy pool with matching endpoint suppresses duplicate Clash offline banner.
  assert.equal(
    shouldSuppressOverviewOfflineBanner({
      effectiveSafety: primaryEscape,
      multiGateway: false,
      admin: true,
      poolLoaded: true,
      poolFailed: false,
      primaryApiUrl: "http://127.0.0.1:9095",
      overview: aOfflineOverview,
      overviewScope: { explicitId: "", activeIdAtFetch: "" },
    }),
    true
  );

  // Case 5: LKG fallback + Clash offline never suppresses offline banner.
  assert.equal(
    shouldSuppressOverviewOfflineBanner({
      effectiveSafety: { lkg_env_fallback: true, escape_hatch: false },
      multiGateway: false,
      admin: true,
      poolLoaded: true,
      poolFailed: false,
      primaryApiUrl: "http://127.0.0.1:9095",
      overview: aOfflineOverview,
      overviewScope: { explicitId: "", activeIdAtFetch: "" },
    }),
    false
  );

  assert.equal(endpointsMismatch("http://127.0.0.1:9095/", "http://127.0.0.1:9095"), false);
  assert.equal(endpointsMismatch("http://127.0.0.1:9095", "http://192.168.1.3:9095"), true);
});

test("evaluateGatewayTestFeedback and formatNativeProbeFlash distinguish control plane, safety mode, and Clash API", () => {
  // Native escape hatch: ok=true (control plane reachable), health.ok=false, escape_hatch=true, clash_api_ok=false.
  const escapeTest = evaluateGatewayTestFeedback({
    ok: true,
    driver: "native_agent",
    version: "sing-box 1.14.9",
    latency_ms: 12,
    status_code: 200,
    clash_api_ok: false,
    health: { ok: false, status: "escape_hatch", escape_hatch: true, dns_running: true },
    gateway_safety: {
      lkg_env_fallback: false,
      escape_hatch: true,
      escape_hatch_kind: "dataplane",
      escape_hatch_reason: "transit missing",
    },
    error: null,
  });
  assert.equal(escapeTest.tone, "critical");
  assert.equal(escapeTest.controlOk, true);
  assert.equal(escapeTest.monitorOk, false);
  assert.equal(escapeTest.monitorFailed, true);
  assert.equal(escapeTest.flashKind, "warn");
  assert.ok(escapeTest.summary.includes("逃生舱模式"));
  assert.ok(escapeTest.summary.includes("代理转发暂不可用"));
  assert.ok(escapeTest.summary.includes("Clash API 不可达"));
  assert.equal(escapeTest.summary, escapeTest.collapsedSummary);

  // Native normal control plane, but Clash API unreachable.
  const clashDown = evaluateGatewayTestFeedback({
    ok: true,
    driver: "native_agent",
    version: "sing-box 1.14.9",
    latency_ms: 15,
    status_code: 200,
    clash_api_ok: false,
    health: { ok: true, status: "ready" },
    gateway_safety: { lkg_env_fallback: false, escape_hatch: false },
    error: null,
  });
  assert.equal(clashDown.tone, "critical");
  assert.equal(clashDown.monitorOk, false);
  assert.equal(clashDown.monitorFailed, true);
  assert.equal(clashDown.flashKind, "warn");

  // Native LKG fallback + Clash API reachable.
  const lkgOk = evaluateGatewayTestFeedback({
    ok: true,
    driver: "native_agent",
    version: "sing-box 1.14.9",
    latency_ms: 18,
    status_code: 200,
    clash_api_ok: true,
    health: { ok: true, status: "ready" },
    gateway_safety: {
      lkg_env_fallback: true,
      lkg_env_missing_fields: ["GATEWAY_PBR_GW"],
      escape_hatch: false,
    },
    error: null,
  });
  assert.equal(lkgOk.tone, "warning");
  assert.equal(lkgOk.monitorOk, true);
  assert.equal(lkgOk.monitorFailed, false);
  assert.ok(lkgOk.summary.includes("GATEWAY_PBR_GW"));

  // Legacy pure Clash API test.
  const legacyOk = evaluateGatewayTestFeedback({
    ok: true,
    driver: "legacy_ssh",
    version: "1.14.9",
    latency_ms: 9,
    status_code: 200,
    error: null,
  });
  assert.equal(legacyOk.tone, "good");
  assert.equal(legacyOk.monitorOk, true);
  assert.equal(legacyOk.flashKind, "ok");

  // SetupWizard / SystemSettings native detect flash helper.
  const wizardEscape = formatNativeProbeFlash({
    gatewaySafety: { lkg_env_fallback: false, escape_hatch: true },
    health: { ok: false, status: "escape_hatch" },
    clashApiOk: false,
    singboxVersion: "1.14.9",
  });
  assert.equal(wizardEscape.kind, "warn");
  assert.ok(wizardEscape.message.includes("代理转发暂不可用"));

  const wizardClashFail = formatNativeProbeFlash({
    gatewaySafety: { lkg_env_fallback: false, escape_hatch: false },
    health: { ok: true, status: "ready" },
    clashApiOk: false,
    singboxVersion: "1.14.9",
  });
  assert.equal(wizardClashFail.kind, "warn");
  assert.ok(wizardClashFail.message.includes("Clash API"));

  const wizardHealthy = formatNativeProbeFlash({
    gatewaySafety: { lkg_env_fallback: false, escape_hatch: false },
    health: { ok: true, status: "ready" },
    clashApiOk: true,
    singboxVersion: "1.14.9",
    tproxyPort: 7895,
    dnsPort: 1053,
  });
  assert.equal(wizardHealthy.kind, "ok");
});

test("field, upstream, and fault-kind formatting handle edge cases cleanly", () => {
  assert.deepEqual(formatMissingEnvFields(undefined), []);
  assert.deepEqual(formatMissingEnvFields(["  ", "GATEWAY_PBR_GW", "GATEWAY_PBR_GW"]), ["GATEWAY_PBR_GW"]);

  assert.deepEqual(listEscapeHatchUpstreams(null), []);
  assert.deepEqual(
    listEscapeHatchUpstreams([" 223.5.5.5:53 ", "119.29.29.29:53", "223.5.5.5:53", ""]),
    ["223.5.5.5:53", "119.29.29.29:53"]
  );
  assert.equal(formatEscapeHatchUpstreams([]), "默认国内直通上游");
  assert.equal(
    formatEscapeHatchUpstreams(["223.5.5.5:53", "119.29.29.29:53"]),
    "223.5.5.5:53 · 119.29.29.29:53"
  );

  assert.equal(formatEscapeHatchKindLabel("dataplane"), "数据面路由");
  assert.equal(formatEscapeHatchKindLabel("singbox"), "代理内核");
  assert.equal(formatEscapeHatchKindLabel("config"), "网关配置");
  assert.equal(formatEscapeHatchKindLabel(undefined), "启动异常");
});

test("30s offline rescue card and 5-platform Fail-Open guide data satisfy accuracy and restraint rules", () => {
  assert.equal(RESCUE_30S_CARD.title, "断网 30 秒急救卡");
  assert.equal(RESCUE_30S_CARD.commands.length, 2);
  assert.deepEqual(
    RESCUE_30S_CARD.commands.map((c) => ({ id: c.id, code: c.code })),
    [
      { id: "docker", code: "./scripts/upgrade-gateway.sh --rollback" },
      { id: "systemd", code: "sudo policygate-manage rollback" },
    ]
  );

  const net = deriveGuideNetworkInfo({
    gatewayNetwork: {
      network_mode: "pbr_return",
      lan_ip: "192.168.10.2",
      lan_subnet: "192.168.10.0/24",
      lan_gateway_ip: "192.168.10.254",
      transit_ip: "172.28.10.2",
      transit_subnet: "172.28.10.0/24",
      pbr_gw: "172.28.10.1",
    },
  });
  const renderedStep1 = renderGuideTemplate(RESCUE_30S_CARD.step1Detail, net);
  assert.ok(renderedStep1.includes("http://192.168.10.254"));
  assert.ok(renderedStep1.includes("重连 Wi-Fi"));
  assert.ok(!renderedStep1.includes("整机断电"));
  assert.ok(!RESCUE_30S_CARD.escapeHatchTip.includes("锁死"));
  assert.ok(RESCUE_30S_CARD.step2Detail.includes("原部署目录"));
  assert.ok(RESCUE_30S_CARD.step2Detail.includes("切走 VIP"));

  // All 5 PBR platforms provide Fail-Open notes; consumer-router returns null.
  assert.deepEqual(
    ROUTER_FAIL_OPEN_GUIDE.platforms.map((p) => p.id),
    ["unifi", "opnsense", "routeros", "ikuai", "openwrt"]
  );
  for (const id of ["unifi", "opnsense", "routeros", "ikuai", "openwrt"]) {
    const note = getRouterFailOpenNote(id);
    assert.ok(note, `missing Fail-Open guide for ${id}`);
    const rendered = renderGuideTemplate(note.summary, net);
    assert.ok(!rendered.includes("{{"), `unresolved placeholder in ${id} Fail-Open guide`);
  }
  assert.equal(getRouterFailOpenNote("consumer-router"), null);
  assert.ok(!ROUTER_FAIL_OPEN_GUIDE.boundary.includes("3 秒"));
  assert.ok(!ROUTER_FAIL_OPEN_GUIDE.boundary.includes("整机断电"));

  // Platform-specific R1 accuracy assertions:
  assert.ok(getRouterFailOpenNote("openwrt")?.summary.includes("默认值为 1"));
  assert.ok(getRouterFailOpenNote("opnsense")?.summary.includes("PolicyGate_FailOpen"));
  const rosPbr = ROUTER_GUIDES.find((r) => r.id === "routeros")?.variants.find((v) => v.id === "pbr_return");
  assert.ok(rosPbr?.commands?.[0]?.code.includes("check-gateway=ping"));
  const opnsensePbr = ROUTER_GUIDES.find((r) => r.id === "opnsense")?.variants.find((v) => v.id === "pbr_return");
  assert.ok(opnsensePbr?.steps.some((s) => s.detail.includes("PolicyGate_FailOpen")));
});
