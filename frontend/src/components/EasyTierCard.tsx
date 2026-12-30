import { useCallback, useEffect, useState } from "react";
import { Check, ChevronDown, Copy, Network, RefreshCw, RotateCw } from "lucide-react";
import { api, type EasyTierView } from "../api/client";
import { useToast } from "./ToastProvider";
import { copyToClipboard } from "../utils/settingsMeta";
import {
  EASYTIER_COMPOSE_SNIPPET,
  formatEasyTierUptime,
  getEasyTierBadge,
  splitEasyTierList,
} from "../utils/easytier";

interface Props {
  onSaved: () => void | Promise<void>;
}

const BADGE_STYLE = {
  good: { background: "var(--good-soft)", color: "var(--good-ink)" },
  info: { background: "var(--chip)", color: "var(--text-secondary)" },
  warning: { background: "var(--warning-soft)", color: "var(--warning-ink)" },
  critical: { background: "var(--critical-soft)", color: "var(--critical-ink)" },
} as const;

export function EasyTierCard({ onSaved }: Props) {
  const { flash } = useToast();
  const [config, setConfig] = useState<EasyTierView>();
  const [secret, setSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [peersText, setPeersText] = useState("");
  const [proxyNetworksText, setProxyNetworksText] = useState("");
  const [listenersText, setListenersText] = useState("");
  const [error, setError] = useState("");
  const [syncWarning, setSyncWarning] = useState("");
  const [saving, setSaving] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const populate = useCallback((view: EasyTierView, keepDraft = false) => {
    if (keepDraft) {
      setConfig((prev) =>
        prev
          ? {
              ...prev,
              driver: view.driver,
              uds_supported: view.uds_supported,
              unsupported_reason: view.unsupported_reason,
              suggested_route: view.suggested_route,
              has_network_secret: view.has_network_secret,
              network_secret_preview: view.network_secret_preview,
              gateway_error: view.gateway_error,
              sync_ok: view.sync_ok,
              sync_error: view.sync_error,
              sync_error_code: view.sync_error_code,
              status: view.status,
            }
          : view,
      );
      return;
    }
    setConfig(view);
    setPeersText((view.peers || []).join("\n"));
    setProxyNetworksText((view.proxy_networks || []).join(", "));
    setListenersText((view.listeners || []).join(", "));
    setClearSecret(false);
    setSecret("");
  }, []);

  const refresh = useCallback(async (keepDraft = false) => {
    setRefreshing(true);
    setError("");
    try {
      const view = await api.getEasyTier(true);
      populate(view, keepDraft);
      setSyncWarning("");
    } catch {
      setError("无法读取 EasyTier 配置，请刷新设置");
    } finally {
      setRefreshing(false);
    }
  }, [populate]);

  useEffect(() => {
    let active = true;
    api.getEasyTier(true).then((view) => {
      if (active) populate(view);
    }).catch(() => {
      if (active) setError("无法读取 EasyTier 配置，请刷新设置");
    });
    return () => { active = false; };
  }, [populate]);

  const save = async () => {
    if (!config) return;
    setSaving(true);
    setError("");
    setSyncWarning("");
    try {
      const view = await api.saveEasyTier({
        enabled: config.enabled,
        network_name: config.network_name,
        hostname: config.hostname,
        dhcp: config.dhcp,
        ipv4: config.dhcp ? "" : config.ipv4,
        peers: splitEasyTierList(peersText),
        proxy_networks: splitEasyTierList(proxyNetworksText),
        dev_name: config.dev_name,
        listeners: splitEasyTierList(listenersText),
        enable_exit_node: config.enable_exit_node,
        disable_p2p: config.disable_p2p,
        latency_first: config.latency_first,
        use_smoltcp: config.use_smoltcp,
        multi_thread: config.multi_thread,
        rpc_port: config.rpc_port,
        network_secret: clearSecret || !secret ? undefined : secret,
        clear_network_secret: clearSecret,
      });
      populate(view);
      if (view.sync_ok === false) {
        setSyncWarning(view.sync_error || "配置已保存，但未能同步到网关 EasyTier 进程");
        flash("warn", "EasyTier 配置已保存，但网关未同步生效");
      } else {
        flash("ok", view.enabled ? "EasyTier 已保存并生效" : "EasyTier 已保存并停止");
      }
      void onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : "保存失败");
    } finally {
      setSaving(false);
    }
  };

  const syncNow = async () => {
    setSaving(true);
    setError("");
    setSyncWarning("");
    try {
      const view = await api.syncEasyTier();
      populate(view, true);
      if (view.sync_ok === false) {
        setSyncWarning(view.sync_error || "同步失败");
        flash("warn", view.sync_error || "EasyTier 同步失败");
      } else {
        flash("ok", view.enabled ? "EasyTier 已重启同步" : "EasyTier 已停止");
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "同步失败");
    } finally {
      setSaving(false);
    }
  };

  const copyCompose = async () => {
    const ok = await copyToClipboard(EASYTIER_COMPOSE_SNIPPET);
    flash(ok ? "ok" : "warn", ok ? "已复制 compose 挂载示例" : "复制失败，请手动复制");
  };

  const badge = config ? getEasyTierBadge(config) : null;
  const st = config?.status ?? null;
  const envMissing = Boolean(config?.uds_supported && st && (!st.installed || !st.tun_available));

  return (
    <details className="pp-card p-4 sm:p-5 group text-xs" id="easytier">
      <summary className="flex items-center gap-2 cursor-pointer list-none [&::-webkit-details-marker]:hidden">
        <Network size={16} className="text-[var(--accent)] shrink-0" />
        <span className="font-semibold text-sm flex-1">EasyTier 无公网组网</span>
        {badge && (
          <span className="pp-chip text-[11px]" style={BADGE_STYLE[badge.tone]}>
            {badge.label}
          </span>
        )}
        <ChevronDown size={15} className="group-open:rotate-180" />
      </summary>

      {!config && error && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl p-3 bg-[var(--surface-2)]">
          <span role="alert" className="text-[var(--critical-ink)]">{error}</span>
          <button
            type="button"
            className="pp-btn !py-1 !px-2 text-[11px]"
            disabled={refreshing}
            onClick={() => void refresh(false)}
          >
            <RefreshCw size={12} className={refreshing ? "animate-spin" : ""} /> 重试加载
          </button>
        </div>
      )}

      {config && (
        <fieldset disabled={saving} className="space-y-4 min-w-0 mt-4">
          <div className="flex gap-2 items-center justify-between rounded-xl p-3 bg-[var(--surface-2)]">
            <div className="space-y-1">
              <div className="font-semibold">启用 EasyTier</div>
              <div className="text-[var(--text-secondary)]">
                由网关控制进程独立托管，保存即刻生效，不中断 sing-box 代理流量。
              </div>
            </div>
            <input
              type="checkbox"
              role="switch"
              aria-label="启用 EasyTier"
              className="pg-ts-toggle"
              checked={config.enabled}
              onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
            />
          </div>

          {!config.uds_supported && (
            <p className="text-[var(--warning-ink)]">
              {config.unsupported_reason || "当前网关驱动不支持托管 EasyTier（需原生网关 + 本地 UDS）。"}
            </p>
          )}
          {config.uds_supported && (!st || config.gateway_error) && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl p-3 bg-[var(--surface-2)]">
              <span role="alert" className="text-[var(--critical-ink)]">
                {config.gateway_error || "暂未获取到网关 EasyTier 状态"}
              </span>
              <button
                type="button"
                className="pp-btn !py-1 !px-2 text-[11px]"
                disabled={refreshing}
                onClick={() => void refresh(true)}
              >
                <RefreshCw size={12} className={refreshing ? "animate-spin" : ""} /> 重试连接
              </button>
            </div>
          )}

          {envMissing && st && (
            <div className="rounded-xl p-3 bg-[var(--surface-2)] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[var(--warning-ink)]">
                  {!st.installed
                    ? "未检测到 easytier-core 二进制（默认路径 /usr/local/bin/easytier-core）"
                    : "检测到 easytier-core，但网关容器缺少 /dev/net/tun 设备"}
                </span>
                <div className="flex gap-2">
                  <button type="button" className="pp-btn !py-1 !px-2 text-[11px]" onClick={() => void copyCompose()}>
                    <Copy size={12} /> 复制挂载片段
                  </button>
                  <button
                    type="button"
                    className="pp-btn !py-1 !px-2 text-[11px]"
                    disabled={refreshing}
                    onClick={() => void refresh(true)}
                  >
                    <RefreshCw size={12} className={refreshing ? "animate-spin" : ""} /> 重新检测
                  </button>
                </div>
              </div>
              <pre className="mono text-[11px] overflow-x-auto p-2.5 rounded-lg bg-[var(--surface)] text-[var(--text-secondary)]">
                {EASYTIER_COMPOSE_SNIPPET}
              </pre>
            </div>
          )}

          {st && st.installed && st.tun_available && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl p-3 bg-[var(--surface-2)]">
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[var(--text-secondary)]">
                {st.version && <span className="mono">{st.version}</span>}
                <span>网卡 <strong className="mono text-[var(--text)]">{st.dev_name || config.dev_name}</strong></span>
                {st.running ? (
                  <>
                    <span>PID <strong className="mono text-[var(--text)]">{st.pid}</strong></span>
                    <span>运行 <strong className="mono text-[var(--text)]">{formatEasyTierUptime(st.uptime_sec)}</strong></span>
                    {st.virtual_ip && (
                      <span>虚拟 IP <strong className="mono text-[var(--text)]">{st.virtual_ip}</strong></span>
                    )}
                    {st.restarts > 0 && <span>重启 {st.restarts} 次</span>}
                  </>
                ) : (
                  <span>进程未运行</span>
                )}
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  className="pp-btn !py-1 !px-2 text-[11px]"
                  disabled={refreshing}
                  onClick={() => void refresh(true)}
                >
                  <RefreshCw size={12} className={refreshing ? "animate-spin" : ""} /> 刷新状态
                </button>
                {config.enabled && (
                  <button
                    type="button"
                    className="pp-btn !py-1 !px-2 text-[11px]"
                    onClick={() => void syncNow()}
                  >
                    <RotateCw size={12} /> 重启进程
                  </button>
                )}
              </div>
            </div>
          )}

          {(syncWarning || st?.last_error) && (
            <p role="alert" className="text-[var(--critical-ink)]">
              {syncWarning || st?.last_error}
            </p>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <label className="space-y-1.5">
              <span>组网名称 · Network Name</span>
              <input
                className="pp-input w-full mono"
                value={config.network_name}
                maxLength={64}
                placeholder="home-mesh"
                onChange={(e) => setConfig({ ...config, network_name: e.target.value })}
              />
            </label>

            <div>
              <label className="block space-y-1.5">
                <span>组网密钥 · Network Secret</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  className="pp-input w-full mono"
                  value={secret}
                  placeholder={config.network_secret_preview || "输入共享密钥"}
                  disabled={clearSecret}
                  onChange={(e) => setSecret(e.target.value)}
                />
              </label>
              {config.has_network_secret && (
                <label className="flex items-center gap-2 mt-2">
                  <input
                    type="checkbox"
                    checked={clearSecret}
                    onChange={(e) => {
                      setClearSecret(e.target.checked);
                      setSecret("");
                    }}
                  />
                  清空密钥
                </label>
              )}
            </div>

            <label className="space-y-1.5">
              <span>主机名 · Hostname</span>
              <input
                className="pp-input w-full mono"
                value={config.hostname}
                maxLength={63}
                onChange={(e) => setConfig({ ...config, hostname: e.target.value })}
              />
            </label>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span>虚拟 IPv4</span>
                <label className="flex items-center gap-1.5 text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={config.dhcp}
                    onChange={(e) => setConfig({ ...config, dhcp: e.target.checked })}
                  />
                  DHCP 自动分配
                </label>
              </div>
              <input
                className="pp-input w-full mono"
                value={config.dhcp ? "" : config.ipv4}
                disabled={config.dhcp}
                placeholder={config.dhcp ? "由组网 DHCP 自动分配" : "10.0.0.1/24"}
                onChange={(e) => setConfig({ ...config, ipv4: e.target.value })}
              />
            </div>

            <label className="space-y-1.5">
              <span>对端 / 公共中继 · Peers（每行或逗号分隔）</span>
              <textarea
                rows={2}
                className="pp-input w-full mono"
                value={peersText}
                placeholder="tcp://public.easytier.top:11010"
                onChange={(e) => setPeersText(e.target.value)}
              />
            </label>

            <div>
              <label className="block space-y-1.5">
                <span>公布内网网段 · Proxy Networks（CIDR）</span>
                <input
                  className="pp-input w-full mono"
                  value={proxyNetworksText}
                  placeholder={config.suggested_route || "192.168.1.0/24"}
                  onChange={(e) => setProxyNetworksText(e.target.value)}
                />
              </label>
              {config.suggested_route && !proxyNetworksText && (
                <button
                  type="button"
                  className="mt-1 text-[var(--accent)] cursor-pointer"
                  onClick={() => setProxyNetworksText(config.suggested_route)}
                >
                  使用网关网段 {config.suggested_route}
                </button>
              )}
            </div>
          </div>

          <details className="rounded-xl bg-[var(--surface-2)] p-3">
            <summary className="cursor-pointer font-medium text-[var(--text-secondary)]">
              进阶参数（网卡名、监听地址、出口节点与路由开关）
            </summary>
            <div className="space-y-3 mt-3">
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="space-y-1.5">
                  <span>TUN 网卡名</span>
                  <input
                    className="pp-input w-full mono"
                    value={config.dev_name}
                    maxLength={15}
                    onChange={(e) => setConfig({ ...config, dev_name: e.target.value })}
                  />
                </label>
                <label className="space-y-1.5">
                  <span>本地监听（留空仅外连）</span>
                  <input
                    className="pp-input w-full mono"
                    value={listenersText}
                    placeholder="tcp://0.0.0.0:11010"
                    onChange={(e) => setListenersText(e.target.value)}
                  />
                </label>
                <label className="space-y-1.5">
                  <span>本地 RPC 端口（127.0.0.1）</span>
                  <input
                    type="number"
                    min={1024}
                    max={65535}
                    className="pp-input w-full mono"
                    value={config.rpc_port}
                    onChange={(e) => setConfig({ ...config, rpc_port: Number(e.target.value) || 15888 })}
                  />
                </label>
              </div>
              <div className="flex flex-wrap gap-x-5 gap-y-2.5">
                <label className="flex gap-2 items-center">
                  <input
                    type="checkbox"
                    checked={config.enable_exit_node}
                    onChange={(e) => setConfig({ ...config, enable_exit_node: e.target.checked })}
                  />
                  允许作为出口节点 (Exit Node)
                </label>
                <label className="flex gap-2 items-center">
                  <input
                    type="checkbox"
                    checked={config.disable_p2p}
                    onChange={(e) => setConfig({ ...config, disable_p2p: e.target.checked })}
                  />
                  禁用 P2P（强制中继）
                </label>
                <label className="flex gap-2 items-center">
                  <input
                    type="checkbox"
                    checked={config.latency_first}
                    onChange={(e) => setConfig({ ...config, latency_first: e.target.checked })}
                  />
                  延迟优先
                </label>
                <label className="flex gap-2 items-center">
                  <input
                    type="checkbox"
                    checked={config.use_smoltcp}
                    onChange={(e) => setConfig({ ...config, use_smoltcp: e.target.checked })}
                  />
                  用户态协议栈 (smoltcp)
                </label>
                <label className="flex gap-2 items-center">
                  <input
                    type="checkbox"
                    checked={config.multi_thread}
                    onChange={(e) => setConfig({ ...config, multi_thread: e.target.checked })}
                  />
                  多线程
                </label>
              </div>
              {config.enable_exit_node && (
                <p className="text-[var(--warning-ink)]">
                  开启后，同一组网内设备可通过家庭网关访问互联网，请确保组网密钥安全。
                </p>
              )}
            </div>
          </details>

          {st?.running && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold">在线节点</span>
                {!st.cli_installed && (
                  <span className="text-[var(--text-secondary)]">
                    挂载 easytier-cli 后可展示在线节点与延迟
                  </span>
                )}
              </div>
              {st.cli_installed && (
                st.peers.length === 0 ? (
                  <p className="text-[var(--text-secondary)]">暂无其他在线节点。</p>
                ) : (
                  <div className="overflow-x-auto rounded-xl bg-[var(--surface-2)]">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="text-[var(--text-secondary)] border-b border-[var(--border)]">
                          <th className="py-2 px-3 font-medium">主机名</th>
                          <th className="py-2 px-3 font-medium">虚拟 IP</th>
                          <th className="py-2 px-3 font-medium">通道</th>
                          <th className="py-2 px-3 font-medium">NAT</th>
                          <th className="py-2 px-3 font-medium">延迟</th>
                        </tr>
                      </thead>
                      <tbody>
                        {st.peers.map((peer, idx) => (
                          <tr key={`${peer.hostname}-${peer.ipv4}-${idx}`} className="border-t border-[var(--border)]">
                            <td className="py-1.5 px-3 font-medium">{peer.hostname || "—"}</td>
                            <td className="py-1.5 px-3 mono">{peer.ipv4 || "—"}</td>
                            <td className="py-1.5 px-3 mono">{peer.cost || peer.tunnel_proto || "—"}</td>
                            <td className="py-1.5 px-3">{peer.nat_type || "—"}</td>
                            <td className="py-1.5 px-3 mono">{peer.latency_ms ? `${peer.latency_ms} ms` : "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              )}
            </div>
          )}

          <div className="flex gap-2 flex-wrap items-center justify-end">
            <button type="button" className="pp-btn pp-btn-primary" onClick={() => void save()}>
              <Check size={14} /> 保存并生效
            </button>
          </div>
        </fieldset>
      )}
      {error && <p role="alert" className="mt-3 text-[var(--critical-ink)]">{error}</p>}
    </details>
  );
}
