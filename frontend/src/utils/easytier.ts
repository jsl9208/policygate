import type { EasyTierView } from "../api/client";

export interface EasyTierBadge {
  label: string;
  tone: "good" | "info" | "warning" | "critical";
}

export const EASYTIER_COMPOSE_SNIPPET = `services:
  gateway:
    devices:
      - /dev/net/tun:/dev/net/tun
    volumes:
      - /usr/local/bin/easytier-core:/usr/local/bin/easytier-core:ro
      - /usr/local/bin/easytier-cli:/usr/local/bin/easytier-cli:ro`;

export function splitEasyTierList(raw: string): string[] {
  return raw
    .split(/[\s,，]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function formatEasyTierUptime(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return "< 1m";
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m`;
  return `${Math.floor(sec)}s`;
}

export function getEasyTierBadge(view: EasyTierView): EasyTierBadge {
  if (!view.uds_supported) {
    return { label: "需原生 UDS 网关", tone: "warning" };
  }
  const st = view.status;
  if (!st) {
    return { label: "网关未连接", tone: "critical" };
  }
  if (!st.installed) {
    return { label: "未安装 easytier-core", tone: "warning" };
  }
  if (!st.tun_available) {
    return { label: "缺少 /dev/net/tun", tone: "warning" };
  }
  if (st.running) {
    const parts = ["运行中"];
    if (st.virtual_ip) parts.push(st.virtual_ip.split("/")[0]);
    if (st.cli_installed) parts.push(`${st.peer_count} 节点`);
    return { label: parts.join(" · "), tone: "good" };
  }
  if (view.enabled || st.last_error) {
    return { label: "异常 / 未运行", tone: "critical" };
  }
  return { label: "已就绪 · 未启用", tone: "info" };
}
