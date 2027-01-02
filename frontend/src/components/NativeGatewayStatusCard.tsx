import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck } from "lucide-react";
import type { GatewaySafetyStatus, NativeGatewayHealthSummary } from "../types";
import { formatEscapeHatchUpstreams, resolveNativeCardSafety } from "../utils/gatewaySafety";

export interface NativeProbeSnapshot {
  endpoint?: string;
  ok: boolean;
  singboxVersion?: string | null;
  singboxTags?: string[];
  capabilities?: Record<string, unknown> | null;
  networkMode?: string | null;
  proxyEngine?: string | null;
  lkgAvailable?: boolean;
  health?: NativeGatewayHealthSummary | null;
  gatewaySafety?: GatewaySafetyStatus | null;
  tproxyPort?: number | null;
  dnsPort?: number | null;
  mixedPort?: number | null;
  clashApiOk?: boolean | null;
  latencyMs?: number | null;
  error?: string | null;
}

function formatNetworkMode(mode?: string | null): string {
  if (mode === "pbr_return") return "pbr_return（策略路由回注）";
  if (mode === "side_router") return "side_router（旁路由）";
  if (mode === "none") return "none（仅控制面/无数据面）";
  return mode || "未知";
}

function formatProxyEngine(engine?: string | null): string {
  if (engine === "tproxy") return "TProxy + nftables";
  if (engine === "tun") return "TUN";
  return engine || "未知";
}

function formatHealthStatus(status?: string | null): string {
  switch ((status || "").toLowerCase()) {
    case "ready":
    case "ok":
    case "healthy":
      return "运行就绪";
    case "escape_hatch":
      return "逃生舱 DNS 保底";
    case "degraded":
      return "降级运行";
    case "starting":
      return "启动中";
    case "stopped":
      return "已停止";
    default:
      return status || "未知";
  }
}

export function NativeGatewayStatusCard({ snapshot }: { snapshot: NativeProbeSnapshot }) {
  if (!snapshot.ok) {
    return (
      <div
        className="rounded-lg px-3 py-2.5 text-xs flex items-start gap-2"
        style={{
          background: "var(--critical-soft)",
          color: "var(--critical-ink)",
          border: "1px solid var(--critical)",
        }}
      >
        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
        <span>{snapshot.error || "原生网关控制口探测失败，请检查 gateway 容器状态与控制口配置"}</span>
      </div>
    );
  }

  const safety = resolveNativeCardSafety({
    gatewaySafety: snapshot.gatewaySafety,
    health: snapshot.health,
    singboxVersion: snapshot.singboxVersion,
  });
  const healthStatus = snapshot.health?.status;
  const sbRunning = snapshot.health?.singbox?.running;
  const sbPid = snapshot.health?.singbox?.pid;

  const toneStyle =
    safety.mode === "escape_hatch"
      ? {
          background: "var(--critical-soft)",
          color: "var(--critical-ink)",
          border: "1px solid var(--critical)",
        }
      : safety.mode === "lkg_env_fallback"
      ? {
          background: "var(--warning-soft)",
          color: "var(--warning-ink)",
          border: "1px solid var(--warning)",
        }
      : {
          background: "var(--good-soft)",
          color: "var(--good-ink)",
          border: "1px solid var(--good)",
        };

  return (
    <div
      className="rounded-lg p-3 space-y-2.5 text-xs"
      data-testid="native-gateway-status-card"
      data-safety-mode={safety.mode}
      style={toneStyle}
    >
      {snapshot.endpoint && <div className="mono break-all">已连接端点 {snapshot.endpoint}</div>}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="font-semibold flex items-center gap-1.5 flex-wrap">
          {safety.mode === "escape_hatch" ? (
            <ShieldAlert size={14} className="shrink-0" />
          ) : safety.mode === "lkg_env_fallback" ? (
            <AlertTriangle size={14} className="shrink-0" />
          ) : (
            <CheckCircle2 size={14} className="shrink-0" />
          )}
          <span>{safety.headline}</span>
          {safety.badgeLabel && (
            <span
              className="px-1.5 py-0.5 rounded text-[10.5px] font-semibold"
              style={{
                background: "var(--surface-1)",
                color: safety.mode === "escape_hatch" ? "var(--critical-ink)" : "var(--warning-ink)",
                border: `1px solid ${safety.mode === "escape_hatch" ? "var(--critical)" : "var(--warning)"}`,
              }}
            >
              {safety.badgeLabel}
            </span>
          )}
        </div>
        <div className="flex items-center gap-1.5 flex-wrap text-[11px]">
          {typeof snapshot.latencyMs === "number" && (
            <span className="mono">{snapshot.latencyMs} ms</span>
          )}
          {healthStatus && (
            <span
              className="px-1.5 py-0.5 rounded font-medium"
              style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
            >
              状态：{formatHealthStatus(healthStatus)}
              {sbRunning && sbPid ? ` · PID ${sbPid}` : ""}
            </span>
          )}
        </div>
      </div>

      {safety.mode === "escape_hatch" && (
        <div
          className="rounded px-2.5 py-2 space-y-1 text-[11.5px]"
          style={{
            background: "var(--surface-1)",
            color: "var(--text-primary)",
            border: "1px solid color-mix(in srgb, var(--critical) 35%, var(--border))",
          }}
        >
          <div className="font-medium" style={{ color: "var(--critical-ink)" }}>
            故障环节：{safety.kindLabel}
            {safety.dnsRunning === true ? " · 内置 :53 正在直通保底" : ""}
          </div>
          {safety.reason && <div className="mono break-words text-[11px]">{safety.reason}</div>}
          <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
            直通上游：<span className="mono">{formatEscapeHatchUpstreams(safety.upstreams)}</span>
          </div>
          {safety.missingFields.length > 0 && (
            <div className="text-[11px]" style={{ color: "var(--warning-ink)" }}>
              同时缺少环境变量：<span className="mono">{safety.missingFields.join("、")}</span>
            </div>
          )}
        </div>
      )}

      {safety.mode === "lkg_env_fallback" && (
        <div
          className="rounded px-2.5 py-2 space-y-1 text-[11.5px]"
          style={{
            background: "var(--surface-1)",
            color: "var(--text-primary)",
            border: "1px solid color-mix(in srgb, var(--warning) 42%, var(--border))",
          }}
        >
          <div className="font-medium" style={{ color: "var(--warning-ink)" }}>
            启动时缺少环境变量，已临时沿用上次正常记录
          </div>
          {safety.missingFields.length > 0 && (
            <div className="flex flex-wrap items-center gap-1 text-[11px]">
              <span style={{ color: "var(--text-secondary)" }}>缺失变量：</span>
              {safety.missingFields.map((field) => (
                <span
                  key={field}
                  className="mono px-1.5 py-0.5 rounded"
                  style={{ background: "var(--surface-2)", color: "var(--text-primary)" }}
                >
                  {field}
                </span>
              ))}
            </div>
          )}
          <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
            请先补齐原环境文件（Docker 如 <code className="mono">.env.stack</code> /{" "}
            <code className="mono">.env.aio</code> / <code className="mono">.env.gateway</code>
            ，systemd 为 <code className="mono">/etc/policygate/policygate.env</code>
            ）：Docker 带 <code className="mono">--compose-file</code>、<code className="mono">--env-file</code>{" "}
            及 <code className="mono">--target-tag</code> / <code className="mono">--image</code>{" "}
            运行升级脚本重建；systemd 补齐后重启服务。
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
        <div
          className="rounded px-2.5 py-1.5"
          style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
        >
          <div style={{ color: "var(--text-muted)" }}>网络模式</div>
          <div className="font-semibold mono mt-0.5">{formatNetworkMode(snapshot.networkMode)}</div>
        </div>
        <div
          className="rounded px-2.5 py-1.5"
          style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
        >
          <div style={{ color: "var(--text-muted)" }}>数据面引擎</div>
          <div className="font-semibold mono mt-0.5">{formatProxyEngine(snapshot.proxyEngine)}</div>
        </div>
        <div
          className="rounded px-2.5 py-1.5"
          style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
        >
          <div className="flex items-center gap-1" style={{ color: "var(--text-muted)" }}>
            <ShieldCheck size={11} /> 异常自动回滚
          </div>
          <div className="font-semibold mt-0.5">
            {snapshot.lkgAvailable ? "已就绪（崩溃时自动回滚）" : "待首次发布后生成自动回滚快照"}
          </div>
        </div>
      </div>

      {(snapshot.tproxyPort || snapshot.dnsPort || snapshot.mixedPort) && (
        <div className="text-[11px] mono" style={{ color: "var(--text-primary)" }}>
          已探测端口：TProxy {snapshot.tproxyPort ?? 7895} · DNS {snapshot.dnsPort ?? 1053} · Mixed{" "}
          {snapshot.mixedPort ?? 7890}
          {snapshot.clashApiOk === true
            ? " · Clash API 连通正常"
            : snapshot.clashApiOk === false
            ? " · Clash API 暂不可达（请核对地址或密钥）"
            : ""}
        </div>
      )}
    </div>
  );
}
