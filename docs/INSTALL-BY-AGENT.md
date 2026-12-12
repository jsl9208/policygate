# PolicyGate AI Agent 辅助安装操作手册（Runbook）

> **致通用 AI Agent（任意具备终端与文件读写能力的 AI 编程助手）**：当你被用户要求安装或接入 PolicyGate 时，请**严格遵循本手册的分阶段步骤、`[AUTO]` / `[NEED_HUMAN]` 边界与安全红线**执行，不得跳步、不得猜测网络参数、不得索取或回显任何敏感凭据。

---

## 给用户的「一句话启动提示词」

如需由通用 AI Agent / AI 编程助手协助完成安装，将以下提示词（连同仓库地址或本地路径）发给助手即可：

```text
请先阅读当前仓库的 docs/INSTALL-BY-AGENT.md，严格按照其中的 [AUTO] / [NEED_HUMAN] 标记和安全红线，分阶段引导我完成 PolicyGate 的环境预检、容器启动、网页初始化引导、首次发布和全链路验收。
```

---

## 适用边界与支持矩阵

开始前，Agent 与用户应先确认目标部署方式：

| 支持级别 | 部署方式与架构 | 说明与编排入口 |
| :--- | :--- | :--- |
| **推荐（开箱全功能）** | **方式一 · 3+1 原生 `sing-box` 网关全栈**（`pbr_return` 或 `side_router`，RealIP + TProxy + AdGuard Home，免 SSH） | 使用 `docker-compose.stack.yml` + `.env.stack`。数据面与控制面解耦（重启 `panel` 不断网/不断 DNS）、支持 UDS + Token 控制面、LKG 自动回滚与 `scripts/upgrade-gateway.sh` 内核升级。详细运维见 [3+1 原生网关栈指南](NATIVE-GATEWAY-STACK.md)。 |
| **兼容可用** | **方式二 · 对接已有 OpenWrt `momo` / 通用 Linux `sing-box 1.12.x` 网关，或纯客户端模式**（`legacy_ssh` / `client_only`） | 使用根目录 `docker-compose.yml` 单容器启动控制面。完整保留 SSH 探测重载与 `extras/pbr-return`；驱动类型与模式随时可在「系统设置」免重启热切换。 |
| **暂不支持** | FakeIP 架构（如 MosDNS FakeIP 静态路由）、纯 Mihomo 透明代理主网关 | 链路体检会主动告警 `198.18.0.0/15`、`28.0.0.0/8`；当前网关数据面与模板面向 `sing-box 1.12.x`。 |

---

## Agent 执行契约与安全红线（必读）

### 标记约定
- **`[AUTO]`**：Agent 可在获得本任务授权后直接执行（只读探测、本地目录准备、生成随机本地令牌文件但不回显内容、编写未追踪的 `.env.stack` / `docker-compose.override.yml`、容器构建启动、健康检查与只读诊断 API 调用）。
- **`[NEED_HUMAN]`**：Agent **必须在此暂停**，向用户输出清晰的问题清单、浏览器操作指引或精确的变更方案与回滚命令，**等待用户明确回复确认后**才能继续下一步。

### 五条不可逾越的安全与工程红线
1. **绝不在聊天中收集敏感凭据**：**禁止**要求用户在对话中粘贴外部订阅 URL、AdGuard Home 账号密码、`clash_api.secret`、UniFi API Key、`ADMIN_AUTH_TOKEN` 或 SSH 私钥原文。所有敏感凭据一律引导用户在 PolicyGate 网页端（4 步初始化引导 / 「系统设置」）直接填写（自动 `0600` 落盘且热生效）。
2. **绝不泄露或提交机密文件**：**禁止**在终端输出、日志、`echo`、`cat` 回显或 `git add` 中包含 `secrets/` 目录下的任何文件（含 `secrets/gateway-ctl.token`）、`.env` 或 `.env.stack` 的敏感内容。
3. **绝不修改受 Git 追踪的 Compose 文件**：**禁止**修改 `docker-compose.yml` 或 `docker-compose.stack.yml`。如需自定义端口映射、额外网络或挂载卷，**必须**通过未追踪的 `.env` / `.env.stack` 或 `docker-compose.override.yml` 实现，保持仓库工作区干净。
4. **网络/路由变更前必须先展示方案并获确认**：在对宿主机 `sysctl`、路由器 PBR/Exclude NAT、`extras/pbr-return` 或任何防火墙规则执行写入前，**必须**先展示完整配置内容以及**精确回滚命令**，取得用户明确同意后方可执行。
5. **绝不猜测网络参数与凭据**：**禁止**凭空猜测局域网 IP、端口、VLAN 接口名（如 `eth0.90` / `br0-lan.90`）、SSH 用户名或服务重启命令——必须先通过 Phase 0 询问用户，或通过 Phase 1 只读探测核实。

---

## Phase 0 `[NEED_HUMAN]` — 环境摸底提问模板

Agent 接手任务后，第一步向用户发送如下精简问卷（若用户已在初始指令中说明部分信息，仅追问缺失项）：

> 请确认以下基础环境信息（**请勿在聊天中发送任何密码、密钥或外部订阅链接**）：
>
> 1. **部署方式**：你计划采用哪一种？
>    - **方式一（推荐）**：3+1 原生 `sing-box` 网关全栈（`docker-compose.stack.yml`，免 SSH）
>      - 1A. 主路由 PBR + Exclude NAT 模式（`pbr_return`）
>      - 1B. 单网卡标准旁路由模式（`side_router`）
>    - **方式二（兼容）**：仅部署控制面（`docker-compose.yml`），对接已有网关或纯客户端模式
>      - 2A. 主路由 PBR + 已有 OpenWrt `momo` / `sing-box 1.12.x`（`pbr_router` + `legacy_ssh`）
>      - 2B. 传统旁路由 + 已有 `sing-box 1.12.x`（`side_router` + `legacy_ssh`）
>      - 2C. 仅多端订阅与外部订阅整合，无透明代理网关（`client_only`）
> 2. **宿主机信息**：Docker 宿主机（或非特权 LXC）的局域网 IP、管理端口（默认 `8080`）、局域网网段（例如 `192.168.1.0/24`）及 LAN 网卡名（例如 `eth0`）？
> 3. **网络拓扑参数（按所选方式回复）**：
>    - 若选 **方式一 `pbr_return`**：请提供 Transit VLAN 接口名与主路由中转网关 IP（例如 `eth0.90` / `10.20.0.1`），以及是否同机运行 AdGuard Home（若独立部署请告知其 IP）。
>    - 若选 **方式二 `2A`/`2B`**：请提供已有网关的局域网 IP 与 Clash API 端口（常见 `9095`），以及是否启用内置 SSH 密钥管理与 `extras/pbr-return`。

**⏸️ 检查点**：等待用户回复后进入 Phase 1。

---

## Phase 1 `[AUTO]` — 只读环境预检

Agent 根据 Phase 0 获得的路径，在宿主机执行**纯只读**预检（不得修改系统状态）：

1. **检查 Docker 与 Compose 环境（所有方式）**：
   ```bash
   docker --version
   docker compose version
   docker info >/dev/null && echo "Docker daemon OK"
   ```
2. **检查管理端口占用（所有方式，默认 `8080`）**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   ss -ltnp 2>/dev/null | grep ":${PORT} " || lsof -iTCP:"${PORT}" -sTCP:LISTEN 2>/dev/null || echo "Port ${PORT} is free"
   ```
3. **方式一（3+1 原生网关全栈）专属只读预检**：
   ```bash
   uname -r
   lsmod 2>/dev/null | grep -E 'nf_tables|nft_tproxy|nf_tproxy_ipv4|nf_conntrack' || true
   ip -4 -o addr show
   sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.all.send_redirects 2>/dev/null || true
   ss -lunpt 2>/dev/null | grep -E ':(53|1053|3000|7890|7895|9095)\b' || echo "Dataplane ports free"
   ```
   > 若宿主机 `:53` 被 `systemd-resolved` 占用，或 `ip_forward=0` / `send_redirects=1`（`side_router` 模式必须为 `0`），记录阻塞项并在变更前经用户确认处理（详见 [原生网关栈指南·第 2.1 节](NATIVE-GATEWAY-STACK.md#21-宿主机前置条件)）。
4. **方式二（对接已有外部网关）专属只读预检**：
   ```bash
   curl -sS --connect-timeout 5 -o /dev/null -w "HTTP %{http_code}\n" "http://<GATEWAY_IP>:<CLASH_PORT>/version" || echo "Clash API unreachable"
   ```
   > 首次切管前返回 `HTTP 401` 属正常（旧配置启用了鉴权密钥）；若已有只读免密 SSH，可按需只读探测 `/etc/init.d/momo` 与 `sing-box version`，**严禁**打印远端完整配置文件。

Agent 向用户汇报 Phase 1 预检摘要；若方式一需修改宿主机 `/etc/sysctl.d/99-policygate.conf` 或关闭 `systemd-resolved` stub listener，先展示命令与回滚方法并等待 `[NEED_HUMAN]` 确认后再执行。

---

## Phase 2 `[AUTO]` — 准备目录、构建启动与接口冒烟

### 方式一：启动 3+1 原生 `sing-box` 网关全栈

1. **初始化目录与 `0600` 控制面令牌（严禁回显令牌内容）**：
   ```bash
   mkdir -p ./data ./secrets && chmod 700 ./secrets
   if [ ! -f ./secrets/gateway-ctl.token ]; then
     openssl rand -hex 32 > ./secrets/gateway-ctl.token
     chmod 600 ./secrets/gateway-ctl.token
   fi
   cp -n .env.stack.example .env.stack
   ```
   根据 Phase 0 确认的非敏感网络参数（`SUB_BASE_URL`、`GATEWAY_NETWORK_MODE`、`GATEWAY_LAN_IFACE`、`GATEWAY_LAN_SUBNET`、`GATEWAY_LAN_IP`、`GATEWAY_TRANSIT_IFACE`、`GATEWAY_PBR_GW`、`GATEWAY_DNS_BYPASS_IPS`、`POLICYGATE_PORT`）写入 `.env.stack`（不改动受追踪的 `docker-compose.stack.yml`）。
2. **校验并构建启动 3+1 栈**：
   ```bash
   docker compose -f docker-compose.stack.yml --env-file .env.stack config -q
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
   ```
   > 如用户明确启用 `+1` 容器归因探针，追加 `--profile conn-agent`。
3. **验证权限边界与健康检查**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   for i in $(seq 1 24); do
     if curl -fsS "http://127.0.0.1:${PORT}/health"; then echo ""; break; fi
     sleep 5
   done
   docker compose -f docker-compose.stack.yml --env-file .env.stack ps
   docker inspect --format 'panel: Privileged={{.HostConfig.Privileged}} CapDrop={{.HostConfig.CapDrop}} CapAdd={{.HostConfig.CapAdd}}' policygate-panel
   ```

### 方式二：启动单容器控制面（兼容模式）

1. **初始化目录并启动**：
   ```bash
   mkdir -p ./data ./secrets && chmod 700 ./secrets
   docker compose config -q && docker compose up -d --build
   ```
   > 需修改端口或挂载时使用 `.env`（`POLICYGATE_PORT=...`）或未追踪的 `docker-compose.override.yml`（替换 `ports:` 使用 `ports: !override`），切勿编辑 `docker-compose.yml`。
2. **等待健康检查通过**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   for i in $(seq 1 24); do
     if curl -fsS "http://127.0.0.1:${PORT}/health"; then echo ""; break; fi
     sleep 5
   done
   docker compose ps
   ```

### 通用只读接口冒烟（两种方式均执行）

```bash
PORT="${POLICYGATE_PORT:-8080}"
curl -fsS "http://127.0.0.1:${PORT}/api/setup/status" && echo ""
curl -fsS "http://127.0.0.1:${PORT}/api/features" && echo ""
curl -fsS "http://127.0.0.1:${PORT}/api/status" && echo ""
```

确认全部返回 HTTP `200` 与脱敏 JSON（方式一下 `/api/status` 应显示 `"driver_name": "native_agent"`、`"ssh_available": false`、`"control_available": true`）。

---

## Phase 3 `[NEED_HUMAN]` — 网页端 4 步初始化引导与首次发布

容器健康启动后，Agent **不得代填敏感凭据**，而是引导用户在浏览器打开 **`http://<宿主机IP>:<端口>`**：

- **若为方式一（3+1 原生网关全栈）**：
  1. **第 1 步**：选择对应运行模式（`pbr_router` 或 `side_router`），确认 `SUB_BASE_URL`。
  2. **第 2 步**：选择 **「内置原生 `sing-box` 网关（推荐，免 SSH）」** → 点击 **「从网关自动探测」** 通过 UDS `/v1/info` 自动读取 `sing-box` 版本与端口，保存并下一步。
  3. **第 3 步**：配置同机或独立 AdGuard Home（确认上游为 `127.0.0.1:1053` 或 `<网关IP>:1053`、后备为 `223.5.5.5` 并开启乐观缓存）。
  4. **第 4 步**：添加外部订阅或自建节点，完成向导后前往 **「预演与发布」** 运行预演校验并勾选「发布后重载网关」直接原子推送生效。
- **若为方式二（对接已有外部网关）**：
  1. **第 1 步**：选择 `pbr_router` / `side_router` / `client_only` 并确认 `SUB_BASE_URL`。
  2. **第 2 步**：选择 **外部 OpenWrt `momo`** 或 **外部通用 Linux `sing-box`**，填入网关 IP，按需通过「一键生成 SSH 密钥」→ 网关粘贴授权命令 →「一键检测并自动匹配」完成对接。
  3. **第 3–4 步**：按需配置 AdGuard Home 与外部订阅，完成向导后执行**首次两步切管**（先取消勾选「发布后重载网关」发布一次 → 复制 `sing-box (代理网关)` 链接填入外部网关手动重载一次 → 后续日常发布直接勾选重载）。

**⏸️ 检查点**：等待用户回复「已完成初始化与发布」后继续。若无需配置主路由 PBR / `extras/pbr-return`，直接进入 Phase 5。

---

## Phase 4 `[NEED_HUMAN]` + `[AUTO]`（可选）— 主路由 PBR Exclude NAT 与回程配置

- **方式一 `pbr_return` 模式**：数据面 `policygate_pbr` 已由原生 `gateway` 容器自动管理，**无需**部署 `extras/pbr-return`；仅需 `[NEED_HUMAN]` 在主路由控制台配置指向原生网关 Transit IP（如 `10.20.0.2`）的 PBR 与 **Exclude NAT**（建议先仅对 1 台测试终端配置金丝雀规则，详见 [原生网关栈指南·第 6 节](NATIVE-GATEWAY-STACK.md#6-独立非特权-lxc-旁挂四阶段零风险验收-runbook)）。
- **方式二 `pbr_router`（已有 OpenWrt）**：
  1. `[NEED_HUMAN]` 在主路由配置 PBR 与 Exclude NAT。
  2. `[AUTO]` 准备 `extras/pbr-return/pbr-return.env` 后，完整展示参数、变更清单与精确回滚命令（`/etc/init.d/pbr-return stop`），等待 `[NEED_HUMAN]` 明确回复「确认部署 `pbr-return`」后方可执行 `./deploy.sh`。

---

## Phase 5 `[AUTO]` — 全链路自动验收与汇报

Agent 调用只读非破坏性诊断接口执行 5 项并发体检：

```bash
PORT="${POLICYGATE_PORT:-8080}"
curl -fsS -X POST "http://127.0.0.1:${PORT}/api/diagnostics/run"
```

> 若启用了 `ADMIN_AUTH_TOKEN`，由用户在浏览器 **「实时总览 → 一键链路体检」** 点击运行并反馈结果，Agent **不得索取 `ADMIN_AUTH_TOKEN`**。

### 5 项检查结果解析

| 检查项 `id` | 正常预期 | 异常排查要点 |
| :--- | :--- | :--- |
| `agh` | `ok` | 核对 AdGuard Home 连通性、上游 `:1053` 与国内 `fallback_dns`（`223.5.5.5`）。 |
| `dns_realip` | `ok` | 若命中 `198.18.0.0/15` 或 `28.0.0.0/8`，立即排查并停用链路中残留的 FakeIP DNS 服务；离线内网可在「系统设置」自定义诊断样本域名。 |
| `gateway_proxy` | `ok`（`client_only` 为 `skipped`） | 在「系统设置」测试网关连接，核对 Clash API 地址与密钥及首次发布状态。 |
| `pbr_return` | `pbr_return` 为 `ok`；`side_router` / `client_only` 为 `skipped` | 原生栈检查 `details.dataplane`（`tproxy_table_present` 与 `send_redirects_disabled`）；OpenWrt 兼容模式执行 `/usr/sbin/pbr-return.sh status`。 |
| `conn_agents` | `ok`（未配置为 `skipped`） | 检查宿主机 `conn-agent` 容器与 `:9105/health` 连通性。 |

### 最终验收报告输出模板（严禁包含任何密钥/Token/真实订阅链接）

Agent 输出简洁验收报告：
1. **部署方式与容器状态**：方式一（3+1 原生栈）或方式二（兼容模式）、运行模式、容器健康状态、`panel` 权限边界确认、访问入口；
2. **核心功能就绪情况**：订阅与节点编译发布状态、驱动类型（`native_agent` / `legacy_ssh`）、AdGuard Home / 可选集成状态；
3. **5 项全链路体检明细表**：逐项列出 `status`、`latency_ms` 与 `summary`；
4. **遗留 `warn`/`error` 与建议动作**（若有）；
5. **应急回滚速查**：
   - 策略版本回滚：Web 控制台 **「预演与发布 → 历史版本」** 一键回滚（原生网关运行期故障自动回退 LKG）；
   - 原生网关内核回滚：`./scripts/upgrade-gateway.sh --compose-file docker-compose.stack.yml --env-file .env.stack --rollback`；
   - OpenWrt 回程停用（兼容模式）：`/etc/init.d/pbr-return stop`；
   - 紧急全网恢复直连：在主路由临时停用 PBR 或切回原网关。

---

## 相关文档

- [README.md](../README.md) — 项目概览、双路径快速开始与兼容矩阵
- [3+1 原生 `sing-box` 网关栈指南](NATIVE-GATEWAY-STACK.md) — 原生栈详细配置、内核升级、迁移与 LXC 旁挂验收
- [纯手动安装指南](INSTALL-MANUAL.md) — 适合人类逐步手工执行的安装指南
- [UniFi PBR 同拓扑部署指南](UNIFI-PBR-TOPOLOGY.md) — 主路由 Exclude NAT 与对称回程底层参考
- [外部订阅使用指南](EXTERNAL-SUBSCRIPTIONS.md) — 订阅格式、协议三端兼容性与过滤规则
