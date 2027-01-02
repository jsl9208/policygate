import type {
  GatewayEscapeHatchKind,
  GatewayPoolEntry,
  GatewayPoolStatus,
  GatewaySafetyStatus,
  GatewayTestResponse,
  NativeGatewayHealthSummary,
  RuntimeOverview,
  SystemStatus,
} from "../types";

export type GatewaySafetyMode = "escape_hatch" | "lkg_env_fallback" | "normal";

export interface TopbarSafetyIndicator {
  visible: boolean;
  mode: Exclude<GatewaySafetyMode, "normal">;
  label: string;
  compactLabel: string;
  title: string;
  tone: "critical" | "warning";
}

export interface OverviewSafetyBannerModel {
  mode: Exclude<GatewaySafetyMode, "normal">;
  tone: "critical" | "warning";
  title: string;
  kindLabel?: string;
  reason?: string;
  upstreams: string[];
  upstreamsText: string;
  since?: string;
  missingFields: string[];
  savedAt?: string;
  alsoLkgFallback: boolean;
}

export interface NativeCardSafetyView {
  mode: GatewaySafetyMode;
  badgeLabel: string | null;
  headline: string;
  kindLabel?: string;
  reason?: string;
  upstreams: string[];
  missingFields: string[];
  savedAt?: string;
  dnsRunning: boolean | null;
}

export interface PoolEntrySafetyBadge {
  mode: Exclude<GatewaySafetyMode, "normal">;
  label: string;
  bg: string;
  fg: string;
  title: string;
}

export interface StatusRefreshGuard {
  begin(): number;
  invalidate(): number;
  isCurrent(gen: number): boolean;
  commit(gen: number): boolean;
  current(): number;
}

export interface OverviewSnapshotScope {
  explicitId: string;
  activeIdAtFetch: string;
}

export interface OverviewSafetyResolutionInput {
  primarySafety?: GatewaySafetyStatus | null;
  multiGateway?: boolean;
  poolFailed?: boolean;
  haStandbyHolding?: boolean;
  selectedGateway?: GatewayPoolEntry | null;
  primaryApiUrl?: string | null;
  overview?: Pick<RuntimeOverview, "online" | "momo_api_url"> | null;
}

export interface OverviewOfflineDedupInput extends OverviewSafetyResolutionInput {
  effectiveSafety?: GatewaySafetyStatus | null;
  admin?: boolean;
  poolLoaded?: boolean;
  overviewScope?: OverviewSnapshotScope | null;
  activeTargetId?: string;
  primaryPoolApiUrl?: string | null;
}

export interface GatewayTestFeedback {
  tone: "good" | "warning" | "critical";
  controlOk: boolean;
  monitorOk: boolean;
  monitorFailed: boolean;
  summary: string;
  collapsedSummary: string;
  flashKind: "ok" | "warn" | "error";
  flashMessage: string;
}

export interface NativeProbeFlashFeedback {
  kind: "ok" | "warn";
  message: string;
}

export const DEFAULT_ESCAPE_HATCH_UPSTREAMS = ["223.5.5.5:53", "119.29.29.29:53"] as const;

/**
 * Shared monotonic generation guard for every path that writes `/api/status`
 * (`refreshAll`, `refreshPolicyAndStatus`, `runRollbackMutation`, `refreshGatewaySafety`).
 * Out-of-order or superseded in-flight responses are discarded rather than overwriting newer state.
 */
export function createStatusRefreshGuard(): StatusRefreshGuard {
  let issued = 0;
  let committed = 0;
  return {
    begin(): number {
      issued += 1;
      return issued;
    },
    invalidate(): number {
      issued += 1;
      committed = issued;
      return issued;
    },
    isCurrent(gen: number): boolean {
      return gen === issued && gen > committed;
    },
    commit(gen: number): boolean {
      if (gen !== issued || gen <= committed) {
        return false;
      }
      committed = gen;
      return true;
    },
    current(): number {
      return issued;
    },
  };
}

/**
 * Merges a fresh `/api/status` response onto existing status without preserving stale
 * `gateway_safety` or `gateway_network` when the server omits those fields.
 */
export function mergeRefreshedStatus(
  prev: SystemStatus | null,
  next: SystemStatus
): SystemStatus {
  if (!prev) {
    return {
      ...next,
      gateway_safety: next.gateway_safety ?? null,
      gateway_network: next.gateway_network,
    };
  }
  return {
    ...prev,
    gateway_safety: next.gateway_safety ?? null,
    gateway_network: next.gateway_network,
    settings_generation: next.settings_generation,
    gateway: next.gateway !== undefined ? next.gateway : prev.gateway,
  };
}

export function normalizeEndpointUrl(url?: string | null): string {
  const raw = (url || "").trim().replace(/\/+$/, "");
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    const pathname = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}${pathname}`;
  } catch {
    return raw.toLowerCase();
  }
}

export function endpointsMismatch(a?: string | null, b?: string | null): boolean {
  const na = normalizeEndpointUrl(a);
  const nb = normalizeEndpointUrl(b);
  if (!na || !nb) return false;
  return na !== nb;
}

export function formatMissingEnvFields(fields?: readonly string[] | null): string[] {
  if (!Array.isArray(fields)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of fields) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function listEscapeHatchUpstreams(upstreams?: readonly string[] | null): string[] {
  if (!Array.isArray(upstreams)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of upstreams) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function formatEscapeHatchUpstreams(upstreams?: readonly string[] | null): string {
  const list = listEscapeHatchUpstreams(upstreams);
  if (list.length === 0) return "默认国内直通上游";
  return list.join(" · ");
}

export function formatEscapeHatchKindLabel(kind?: GatewayEscapeHatchKind | string | null): string {
  switch ((kind || "").trim().toLowerCase()) {
    case "dataplane":
      return "数据面路由";
    case "singbox":
      return "代理内核";
    case "config":
      return "网关配置";
    default:
      return "启动异常";
  }
}

export function normalizeGatewaySafety(
  safety?: GatewaySafetyStatus | null,
  fallbackSource?: Partial<GatewaySafetyStatus> | null
): GatewaySafetyStatus | null {
  const primary = safety && typeof safety === "object" ? safety : null;
  const fallback = fallbackSource && typeof fallbackSource === "object" ? fallbackSource : null;
  if (!primary && !fallback) return null;

  const hasAnyFlag =
    typeof primary?.escape_hatch === "boolean" ||
    typeof primary?.lkg_env_fallback === "boolean" ||
    typeof fallback?.escape_hatch === "boolean" ||
    typeof fallback?.lkg_env_fallback === "boolean";
  if (!hasAnyFlag) return null;

  const escapeHatch = Boolean(primary?.escape_hatch ?? fallback?.escape_hatch);
  const lkgEnvFallback = Boolean(primary?.lkg_env_fallback ?? fallback?.lkg_env_fallback);
  const missingFields = formatMissingEnvFields(
    primary?.lkg_env_missing_fields ?? fallback?.lkg_env_missing_fields
  );
  const upstreams = listEscapeHatchUpstreams(
    primary?.escape_hatch_upstreams ?? fallback?.escape_hatch_upstreams
  );
  const kind = primary?.escape_hatch_kind ?? fallback?.escape_hatch_kind;
  const reason = (primary?.escape_hatch_reason ?? fallback?.escape_hatch_reason ?? "").trim();
  const since = (primary?.escape_hatch_since ?? fallback?.escape_hatch_since ?? "").trim();
  const savedAt = (primary?.lkg_env_saved_at ?? fallback?.lkg_env_saved_at ?? "").trim();

  const out: GatewaySafetyStatus = {
    lkg_env_fallback: lkgEnvFallback,
    escape_hatch: escapeHatch,
  };
  if (missingFields.length > 0) out.lkg_env_missing_fields = missingFields;
  if (savedAt) out.lkg_env_saved_at = savedAt;
  if (kind) out.escape_hatch_kind = kind;
  if (reason) out.escape_hatch_reason = reason;
  if (since) out.escape_hatch_since = since;
  if (upstreams.length > 0) out.escape_hatch_upstreams = upstreams;
  return out;
}

export function resolveGatewaySafetyMode(
  safety?: GatewaySafetyStatus | null
): GatewaySafetyMode {
  if (!safety) return "normal";
  if (safety.escape_hatch) return "escape_hatch";
  if (safety.lkg_env_fallback) return "lkg_env_fallback";
  return "normal";
}

export function formatTopbarSafetyIndicator(
  safety?: GatewaySafetyStatus | null
): TopbarSafetyIndicator | null {
  const normalized = normalizeGatewaySafety(safety);
  const mode = resolveGatewaySafetyMode(normalized);
  if (mode === "normal" || !normalized) return null;

  if (mode === "escape_hatch") {
    const reason = normalized.escape_hatch_reason;
    const upstreams = formatEscapeHatchUpstreams(normalized.escape_hatch_upstreams);
    return {
      visible: true,
      mode: "escape_hatch",
      label: "逃生舱 DNS",
      compactLabel: "逃生舱",
      tone: "critical",
      title: reason
        ? `已进入逃生舱（${upstreams} 直通上游）：${reason}。点击查看 30 秒急救卡`
        : `已进入逃生舱（${upstreams} 直通上游），点击查看 30 秒急救卡`,
    };
  }

  const missing = formatMissingEnvFields(normalized.lkg_env_missing_fields);
  return {
    visible: true,
    mode: "lkg_env_fallback",
    label: "环境兜底运行",
    compactLabel: "环境兜底",
    tone: "warning",
    title:
      missing.length > 0
        ? `启动缺少 ${missing.join("、")}，正沿用上次环境配置运行。点击查看 30 秒急救卡`
        : "网关正沿用上次环境配置运行，点击查看 30 秒急救卡",
  };
}

export function resolveOverviewGatewaySafety(
  opts: OverviewSafetyResolutionInput
): GatewaySafetyStatus | null {
  const {
    primarySafety,
    multiGateway,
    poolFailed,
    haStandbyHolding,
    selectedGateway,
    primaryApiUrl,
    overview,
  } = opts;

  if (multiGateway && selectedGateway) {
    if (poolFailed && endpointsMismatch(selectedGateway.api_url, overview?.momo_api_url)) {
      return null;
    }
    if (poolFailed && selectedGateway.role === "primary" && haStandbyHolding) {
      return null;
    }
    const entrySafety = normalizeGatewaySafety(
      selectedGateway.status.gateway_safety,
      selectedGateway.status
    );
    if (entrySafety) return entrySafety;
    if (selectedGateway.role === "primary" && !poolFailed) {
      return normalizeGatewaySafety(primarySafety);
    }
    return null;
  }

  if (endpointsMismatch(primaryApiUrl, overview?.momo_api_url)) {
    return null;
  }
  if (haStandbyHolding) {
    return null;
  }
  return normalizeGatewaySafety(primarySafety);
}

/**
 * Only suppresses the generic Clash API offline banner when we can positively verify that
 * the currently rendered `overview` snapshot belongs to the SAME gateway that is currently
 * reporting `escape_hatch=true`. On pool fetch failure, node mismatch, endpoint mismatch,
 * or HA standby takeover, the real offline error is always preserved.
 */
export function shouldSuppressOverviewOfflineBanner(
  opts: OverviewOfflineDedupInput
): boolean {
  const {
    effectiveSafety,
    multiGateway,
    admin = true,
    poolLoaded = false,
    poolFailed = false,
    haStandbyHolding = false,
    selectedGateway,
    primaryApiUrl,
    primaryPoolApiUrl,
    overview,
    overviewScope,
    activeTargetId,
  } = opts;

  if (!effectiveSafety?.escape_hatch) return false;
  if (!overview || !overviewScope) return false;
  if (poolFailed) return false;

  if (multiGateway) {
    if (!selectedGateway) return false;
    const expectedTargetId = activeTargetId || selectedGateway.id;
    const snapshotTargetId = overviewScope.explicitId || overviewScope.activeIdAtFetch;
    if (!snapshotTargetId || snapshotTargetId !== expectedTargetId) return false;
    if (!selectedGateway.status.escape_hatch && !selectedGateway.status.gateway_safety?.escape_hatch) {
      return false;
    }
    if (endpointsMismatch(selectedGateway.api_url, overview.momo_api_url)) {
      return false;
    }
    return true;
  }

  if (admin && !poolLoaded) return false;
  if (haStandbyHolding) return false;
  const expectedPrimaryUrl = primaryPoolApiUrl || primaryApiUrl;
  if (endpointsMismatch(expectedPrimaryUrl, overview.momo_api_url)) {
    return false;
  }
  return true;
}

export function buildOverviewSafetyBanner(
  safety?: GatewaySafetyStatus | null
): OverviewSafetyBannerModel | null {
  const normalized = normalizeGatewaySafety(safety);
  const mode = resolveGatewaySafetyMode(normalized);
  if (mode === "normal" || !normalized) return null;

  const missingFields = formatMissingEnvFields(normalized.lkg_env_missing_fields);
  const upstreams = listEscapeHatchUpstreams(normalized.escape_hatch_upstreams);

  if (mode === "escape_hatch") {
    return {
      mode: "escape_hatch",
      tone: "critical",
      title: "已进入逃生舱：内置 DNS 降级直通中",
      kindLabel: formatEscapeHatchKindLabel(normalized.escape_hatch_kind),
      reason: normalized.escape_hatch_reason || "代理内核或转发规则启动失败",
      upstreams,
      upstreamsText: formatEscapeHatchUpstreams(upstreams),
      since: normalized.escape_hatch_since,
      missingFields,
      savedAt: normalized.lkg_env_saved_at,
      alsoLkgFallback: Boolean(normalized.lkg_env_fallback),
    };
  }

  return {
    mode: "lkg_env_fallback",
    tone: "warning",
    title: "网关正沿用上次环境配置运行",
    upstreams: [],
    upstreamsText: "",
    missingFields,
    savedAt: normalized.lkg_env_saved_at,
    alsoLkgFallback: false,
  };
}

export function resolveNativeCardSafety(opts: {
  gatewaySafety?: GatewaySafetyStatus | null;
  health?: NativeGatewayHealthSummary | null;
  singboxVersion?: string | null;
}): NativeCardSafetyView {
  const normalized = normalizeGatewaySafety(opts.gatewaySafety, opts.health);
  const mode = resolveGatewaySafetyMode(normalized);
  const versionSuffix = opts.singboxVersion ? `（sing-box ${opts.singboxVersion}）` : "";
  const dnsRunning =
    typeof opts.health?.dns_running === "boolean" ? opts.health.dns_running : null;

  if (mode === "escape_hatch" && normalized) {
    return {
      mode: "escape_hatch",
      badgeLabel: "逃生舱 DNS",
      headline: `原生网关已进入逃生舱${versionSuffix}`,
      kindLabel: formatEscapeHatchKindLabel(normalized.escape_hatch_kind),
      reason: normalized.escape_hatch_reason || "代理内核或转发规则启动失败，内置 :53 正在降级直通",
      upstreams: listEscapeHatchUpstreams(normalized.escape_hatch_upstreams),
      missingFields: formatMissingEnvFields(normalized.lkg_env_missing_fields),
      savedAt: normalized.lkg_env_saved_at,
      dnsRunning,
    };
  }

  if (mode === "lkg_env_fallback" && normalized) {
    return {
      mode: "lkg_env_fallback",
      badgeLabel: "环境兜底",
      headline: opts.singboxVersion
        ? `原生 sing-box ${opts.singboxVersion} 网关运行中（沿用上次环境配置）`
        : "原生 sing-box 网关运行中（沿用上次环境配置）",
      upstreams: [],
      missingFields: formatMissingEnvFields(normalized.lkg_env_missing_fields),
      savedAt: normalized.lkg_env_saved_at,
      dnsRunning,
    };
  }

  return {
    mode: "normal",
    badgeLabel: null,
    headline: `内置原生 sing-box 网关已就绪${versionSuffix}`,
    upstreams: [],
    missingFields: [],
    dnsRunning,
  };
}

export function formatPoolEntrySafetyBadge(
  status?: GatewayPoolStatus | null
): PoolEntrySafetyBadge | null {
  if (!status) return null;
  const normalized = normalizeGatewaySafety(status.gateway_safety, status);
  const mode = resolveGatewaySafetyMode(normalized);
  if (mode === "normal" || !normalized) return null;

  if (mode === "escape_hatch") {
    return {
      mode: "escape_hatch",
      label: "逃生舱 DNS",
      bg: "var(--critical-soft)",
      fg: "var(--critical-ink)",
      title: normalized.escape_hatch_reason
        ? `逃生舱 DNS 降级中：${normalized.escape_hatch_reason}`
        : "代理内核或转发规则异常，内置 :53 正在降级直通",
    };
  }

  const missing = formatMissingEnvFields(normalized.lkg_env_missing_fields);
  return {
    mode: "lkg_env_fallback",
    label: "环境兜底",
    bg: "var(--warning-soft)",
    fg: "var(--warning-ink)",
    title:
      missing.length > 0
        ? `缺少环境变量：${missing.join("、")}，正沿用上次环境配置`
        : "正沿用上次环境配置运行",
  };
}

/**
 * Evaluates `/api/settings/gateway/test` uniformly across expanded tray, collapsed strip,
 * monitor bridge indicator, and toast feedback — separating control-plane reachability,
 * gateway safety mode, health readiness, and Clash API reachability.
 */
export function evaluateGatewayTestFeedback(res: GatewayTestResponse): GatewayTestFeedback {
  if (!res.ok) {
    const err = res.error || "网关连接测试失败";
    return {
      tone: "critical",
      controlOk: false,
      monitorOk: false,
      monitorFailed: true,
      summary: err,
      collapsedSummary: err,
      flashKind: "error",
      flashMessage: err,
    };
  }

  const isNative = res.driver === "native_agent";
  if (!isNative) {
    const ver = res.version || "在线";
    return {
      tone: "good",
      controlOk: false,
      monitorOk: true,
      monitorFailed: false,
      summary: `连通正常 · ${ver} · 往返延迟 ${res.latency_ms} ms`,
      collapsedSummary: `实时监控通道正常 · ${ver} · 往返延迟 ${res.latency_ms} ms`,
      flashKind: "ok",
      flashMessage: `网关连接成功：${ver}（${res.latency_ms} ms）`,
    };
  }

  const safety = normalizeGatewaySafety(res.gateway_safety, res.health);
  const safetyMode = resolveGatewaySafetyMode(safety);
  const missing = formatMissingEnvFields(safety?.lkg_env_missing_fields);
  const clashOk = typeof res.clash_api_ok === "boolean" ? res.clash_api_ok : null;
  const healthOk = typeof res.health?.ok === "boolean" ? res.health.ok : null;
  const latencyText = `${res.latency_ms} ms`;

  if (safetyMode === "escape_hatch") {
    const reason = safety?.escape_hatch_reason || "代理内核或转发规则未就绪";
    const clashPart = clashOk === false ? "，Clash API 不可达" : "";
    const msg = `控制口可达，但网关处于逃生舱模式（代理转发暂不可用${clashPart}）· ${reason}`;
    return {
      tone: "critical",
      controlOk: true,
      monitorOk: clashOk === true,
      monitorFailed: clashOk !== true,
      summary: msg,
      collapsedSummary: msg,
      flashKind: "warn",
      flashMessage: msg,
    };
  }

  if (clashOk === false) {
    const msg =
      safetyMode === "lkg_env_fallback"
        ? "控制口可达（沿用上次环境配置），但 Clash API 暂不可达，请核对监控地址或密钥"
        : "控制口可达，但 Clash API 暂不可达，请核对监控地址或密钥";
    return {
      tone: "critical",
      controlOk: true,
      monitorOk: false,
      monitorFailed: true,
      summary: msg,
      collapsedSummary: msg,
      flashKind: "warn",
      flashMessage: msg,
    };
  }

  if (healthOk === false) {
    const statusLabel = res.health?.status ? `（${res.health.status}）` : "";
    const msg = `控制口可达，但数据面健康检查未就绪${statusLabel}${
      clashOk === true ? " · Clash API 可达" : ""
    }`;
    return {
      tone: "warning",
      controlOk: true,
      monitorOk: clashOk === true,
      monitorFailed: false,
      summary: msg,
      collapsedSummary: msg,
      flashKind: "warn",
      flashMessage: msg,
    };
  }

  if (safetyMode === "lkg_env_fallback") {
    const missingText = missing.length > 0 ? ` · 缺少 ${missing.join("、")}` : "";
    const prefix = clashOk === true ? "控制口与监控通道正常" : "控制口可达";
    const msg = `${prefix}（沿用上次环境配置${missingText}）· 往返延迟 ${latencyText}`;
    return {
      tone: "warning",
      controlOk: true,
      monitorOk: clashOk === true,
      monitorFailed: false,
      summary: msg,
      collapsedSummary: msg,
      flashKind: "warn",
      flashMessage: msg,
    };
  }

  const ver = res.version || "在线";
  if (clashOk === true) {
    return {
      tone: "good",
      controlOk: true,
      monitorOk: true,
      monitorFailed: false,
      summary: `控制口与监控通道正常 · ${ver} · 往返延迟 ${latencyText}`,
      collapsedSummary: `控制口与监控通道正常 · ${ver} · 往返延迟 ${latencyText}`,
      flashKind: "ok",
      flashMessage: `控制口与 Clash API 连接正常：${ver}（${latencyText}）`,
    };
  }

  return {
    tone: "good",
    controlOk: true,
    monitorOk: false,
    monitorFailed: false,
    summary: `控制口可达 · ${ver} · 往返延迟 ${latencyText}`,
    collapsedSummary: `控制口可达 · ${ver} · 往返延迟 ${latencyText}`,
    flashKind: "ok",
    flashMessage: `控制口连接正常：${ver}（${latencyText}）`,
  };
}

/**
 * Formats toast feedback after native control-plane detection (`SystemSettings` & `SetupWizard`),
 * distinguishing control-plane reachability from data-plane safety/health and Clash API status.
 */
export function formatNativeProbeFlash(opts: {
  gatewaySafety?: GatewaySafetyStatus | null;
  health?: NativeGatewayHealthSummary | null;
  clashApiOk?: boolean | null;
  singboxVersion?: string | null;
  tproxyPort?: number | null;
  dnsPort?: number | null;
}): NativeProbeFlashFeedback {
  const safety = normalizeGatewaySafety(opts.gatewaySafety, opts.health);
  const mode = resolveGatewaySafetyMode(safety);

  if (mode === "escape_hatch") {
    return {
      kind: "warn",
      message: "控制口可达，但网关处于逃生舱模式（代理转发暂不可用），请查看下方状态详情",
    };
  }
  if (opts.health?.ok === false) {
    return {
      kind: "warn",
      message: "控制口可达，但数据面尚未就绪，请查看下方状态详情",
    };
  }
  if (opts.clashApiOk === false) {
    return {
      kind: "warn",
      message: "控制口可达，但 Clash API 暂不可达，请核对监控地址或密钥",
    };
  }
  if (mode === "lkg_env_fallback") {
    return {
      kind: "warn",
      message: "控制口可达，当前沿用上次环境配置运行，建议补齐部署环境文件",
    };
  }
  return {
    kind: "ok",
    message: `原生网关探测成功：sing-box ${opts.singboxVersion || "在线"}（TProxy ${
      opts.tproxyPort ?? 7895
    } / DNS ${opts.dnsPort ?? 1053}）`,
  };
}
