#!/usr/bin/env bash
# PolicyGate 独立受控系统更新执行器（由 policygate-updater.path 按需触发）。
# 运行在独立 systemd cgroup 中，重启 policygate-panel / policygate-gateway 时不受中断。
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

data_dir=${DATA_DIR:-/var/lib/policygate/data}
secrets_dir=${SECRETS_DIR:-/var/lib/policygate/secrets}
etc_dir=${POLICYGATE_ETC_DIR:-/etc/policygate}
updater_dir="$data_dir/updater"
req_file="$updater_dir/request.env"
status_file="$updater_dir/status.json"
lock_file="/run/policygate-updater.lock"
manage_bin=${POLICYGATE_MANAGE_BIN:-/usr/local/bin/policygate-manage}
official_repo="https://github.com/jsl9208/policygate/releases"
singbox_api="https://api.github.com/repos/SagerNet/sing-box/releases/tags"
max_kernel_archive_bytes=83886080

# 防止目录或符号链接被篡改，且严格要求属主为 root
if [[ ! -d $updater_dir || -L $updater_dir || $(stat -c %u "$updater_dir") != 0 ]]; then
    exit 0
fi

exec 8>"$lock_file"
flock -n 8 || exit 0

if [[ ! -f $req_file || -L $req_file ]]; then
    exit 0
fi

# 严格确认请求文件属主为 root（与 panel 服务同属主）
if [[ $(stat -c %u "$req_file") != 0 ]]; then
    rm -f "$req_file"
    exit 1
fi

work_req=$(mktemp "$updater_dir/.request.XXXXXXXX")
mv -f "$req_file" "$work_req"

json_escape() {
    local s
    s=$(printf '%s' "$1" | tr '\r\n\t' '   ' | LC_ALL=C tr -d '\000-\037\177')
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

utc_now() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

write_status() {
    local id=$1 action=$2 state=$3 target=$4 progress=$5 message=$6 source=$7 rolled_back=$8 err=$9
    local tmp
    tmp=$(mktemp "$updater_dir/.status.XXXXXXXX")
    printf '{"id":"%s","action":"%s","state":"%s","target":"%s","progress":%d,"message":"%s","source":"%s","rolled_back":%s,"error":"%s","updated_at":"%s"}\n' \
        "$(json_escape "$id")" \
        "$(json_escape "$action")" \
        "$(json_escape "$state")" \
        "$(json_escape "$target")" \
        "$progress" \
        "$(json_escape "$message")" \
        "$(json_escape "$source")" \
        "$rolled_back" \
        "$(json_escape "$err")" \
        "$(utc_now)" > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$status_file"
    if [[ $state == succeeded || $state == failed ]]; then
        final_status_written=1
    fi
}

# 读取有效代理地址：优先环境变量 SUB_FETCH_PROXY，其次读取 root 属主的 runtime_settings.json
resolve_fetch_proxy() {
    if [[ ${SUB_FETCH_PROXY:-} =~ ^(https?|socks5h?)://[^[:space:]]+$ ]]; then
        printf '%s' "$SUB_FETCH_PROXY"
        return 0
    fi
    local rt="$secrets_dir/runtime_settings.json"
    if [[ ! -d $secrets_dir || -L $secrets_dir || $(stat -c %u "$secrets_dir") != 0 ]]; then
        return 0
    fi
    if [[ ! -f $rt || -L $rt || $(stat -c %u "$rt") != 0 ]]; then
        return 0
    fi
    local val
    val=$(sed -nE 's/.*"sub_fetch_proxy"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$rt" | head -n 1 || true)
    if [[ $val =~ ^(https?|socks5h?)://[^[:space:]\"\\]+$ ]]; then
        printf '%s' "$val"
    fi
}

# 从官方固定地址独立拉取 SHA256SUMS，绝不盲信面板侧写入的校验文件；
# 若使用代理则通过 curl -K - 从 stdin 传递代理地址，避免命令行参数泄露凭据，且强制校验 HTTPS TLS 证书。
fetch_official_sums() {
    local ver=$1 dst=$2
    local url="$official_repo/download/$ver/SHA256SUMS"
    local proxy
    proxy=$(resolve_fetch_proxy)
    if [[ -n $proxy ]]; then
        if printf 'proxy = "%s"\n' "$proxy" | curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 -K - "$url" -o "$dst"; then
            return 0
        fi
    fi
    curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 "$url" -o "$dst"
}

fetch_official_singbox_release() {
    local ver=$1 dst=$2
    local url="$singbox_api/v$ver"
    local proxy
    proxy=$(resolve_fetch_proxy)
    if [[ -n $proxy ]]; then
        if printf 'proxy = "%s"\n' "$proxy" | curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 \
            -H 'Accept: application/vnd.github+json' -H 'User-Agent: PolicyGate-Updater' -K - "$url" -o "$dst"; then
            return 0
        fi
    fi
    curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 \
        -H 'Accept: application/vnd.github+json' -H 'User-Agent: PolicyGate-Updater' "$url" -o "$dst"
}

# 从官方 GitHub Release JSON 的 assets[] 中提取目标资产的 sha256 digest（纯 awk 括号深度解析，兼容 gawk/mawk，不依赖 jq/python3）。
extract_asset_sha256_digest() {
    local json_file=$1 target_name=$2
    awk -v target="$target_name" '
    { buf = buf $0 "\n" }
    END {
        s = buf
        idx = index(s, "\"assets\"")
        if (idx == 0) exit 1
        s = substr(s, idx)
        arr = index(s, "[")
        if (arr == 0) exit 1
        n = length(s)
        in_str = 0; esc = 0; depth = 0; top = ""
        for (i = arr + 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (in_str) {
                if (depth == 1) top = top c
                if (esc) { esc = 0 }
                else if (c == "\\") { esc = 1 }
                else if (c == "\"") { in_str = 0 }
                continue
            }
            if (c == "\"") {
                in_str = 1
                if (depth == 1) top = top c
                continue
            }
            if (c == "{") {
                depth++
                if (depth == 1) top = "{"
            } else if (c == "}") {
                if (depth == 1) {
                    top = top "}"
                    if (index(top, "\"name\"") > 0 && index(top, "\"" target "\"") > 0) {
                        if (match(top, /"name"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
                            nm = substr(top, RSTART, RLENGTH)
                            sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", nm)
                            sub(/"$/, "", nm)
                            if (nm == target && match(top, /"digest"[[:space:]]*:[[:space:]]*"sha256:[0-9A-Fa-f]+"/)) {
                                dg = substr(top, RSTART, RLENGTH)
                                sub(/^"digest"[[:space:]]*:[[:space:]]*"sha256:/, "", dg)
                                sub(/"$/, "", dg)
                                if (length(dg) == 64) {
                                    print tolower(dg)
                                    exit 0
                                }
                            }
                        }
                    }
                    top = ""
                }
                depth--
            } else if (c == "]" && depth == 0) {
                break
            } else if (depth == 1) {
                top = top c
            }
        }
        exit 1
    }' "$json_file"
}

req_id=""
req_action=""
req_version=""
req_snapshot=""
req_pkg_dir=""
req_pkg_file=""
req_kernel_dir=""
req_archive_file=""
req_archive_sha256=""
req_kernel_sha256=""
req_source="manual"
pkg_cleanup_dir=""
verify_dir=""
run_log=""
final_status_written=0
current_target_tag=""

# 仅逐行解析受控白名单字段，绝不 source 外部文件
while IFS='=' read -r k v || [[ -n $k ]]; do
    case $k in
        ID) req_id=$v ;;
        ACTION) req_action=$v ;;
        VERSION) req_version=$v ;;
        SNAPSHOT) req_snapshot=$v ;;
        PACKAGE_DIR) req_pkg_dir=$v ;;
        PACKAGE_FILE) req_pkg_file=$v ;;
        KERNEL_DIR) req_kernel_dir=$v ;;
        ARCHIVE_FILE) req_archive_file=$v ;;
        ARCHIVE_SHA256) req_archive_sha256=$v ;;
        KERNEL_SHA256) req_kernel_sha256=$v ;;
        SOURCE) req_source=$v ;;
    esac
done < "$work_req"
rm -f "$work_req"

write_kernel_failure_status() {
    local action=$1 target_tag=$2 log_file=$3
    local rolled=false activated=false err_line=""
    if [[ -n $log_file && -f $log_file ]]; then
        if grep -Fq "Kernel rollback healthy" "$log_file"; then
            rolled=true
        fi
        if grep -Fq "Kernel activation started:" "$log_file"; then
            activated=true
        fi
        err_line=$(grep -E 'PolicyGate:|sing-box .*check failed|Kernel rollback incomplete|Kernel rollback recovery failed|Kernel activation failed|Kernel rollback healthy|failed readiness|Kernel rollback' "$log_file" | tail -n 1 || true)
        [[ -n $err_line ]] || err_line=$(tail -n 1 "$log_file" || true)
    fi
    if [[ -z $err_line ]]; then
        if [[ $action == kernel_upgrade ]]; then
            err_line="sing-box 内核更新失败，请查看 journalctl -u policygate-updater"
        else
            err_line="内核回滚失败，请查看 journalctl -u policygate-updater"
        fi
    fi
    err_line=${err_line:0:260}
    if [[ $rolled == true ]]; then
        if [[ $action == kernel_upgrade ]]; then
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "新内核健康验活未通过，已自动回滚至上一可用内核" "$req_source" true "$err_line"
        else
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "目标内核启动验活失败，已自动恢复原内核" "$req_source" true "$err_line"
        fi
    elif [[ $activated == true ]]; then
        write_status "$req_id" "$action" "failed" "$target_tag" 0 "内核切换异常中断或回滚状态未确认，请检查 journalctl -u policygate-updater 与 /opt/policygate/kernel 备份" "$req_source" false "$err_line"
    else
        if [[ $action == kernel_upgrade ]]; then
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "sing-box 内核更新未生效，现网内核保持原版本不变" "$req_source" false "$err_line"
        else
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "历史内核回滚中止，现网服务保持原版本不变" "$req_source" false "$err_line"
        fi
    fi
}

# shellcheck disable=SC2329
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ $rc != 0 && $final_status_written == 0 && ( $req_action == kernel_upgrade || $req_action == kernel_rollback ) ]]; then
        write_kernel_failure_status "$req_action" "${current_target_tag:-$req_version}" "$run_log" || :
    fi
    if [[ -n $run_log ]]; then
        rm -f "$run_log"
    fi
    if [[ -n $verify_dir && -d $verify_dir && ! -L $verify_dir ]]; then
        rm -rf "$verify_dir"
    fi
    if [[ -n $pkg_cleanup_dir && -d $pkg_cleanup_dir && ! -L $pkg_cleanup_dir ]]; then
        rm -rf "$pkg_cleanup_dir"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

[[ $req_id =~ ^[A-Za-z0-9_-]{4,64}$ ]] || req_id="req-$(date -u +%s)"
[[ $req_source == manual || $req_source == auto ]] || req_source="manual"

if [[ $req_action != upgrade && $req_action != rollback && $req_action != kernel_upgrade && $req_action != kernel_rollback ]]; then
    write_status "$req_id" "$req_action" "failed" "" 0 "不支持的操作类型" "$req_source" false "不支持的更新操作"
    exit 1
fi

if [[ ! -x $manage_bin ]]; then
    write_status "$req_id" "$req_action" "failed" "${req_version:-$req_snapshot}" 0 "未找到受管升级工具" "$req_source" false "缺少 /usr/local/bin/policygate-manage"
    exit 1
fi

run_log=$(mktemp "$updater_dir/.run.XXXXXXXX")

if [[ $req_action == upgrade ]]; then
    if [[ ! $req_version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        write_status "$req_id" "upgrade" "failed" "$req_version" 0 "版本号格式不合法" "$req_source" false "版本号格式非法"
        exit 1
    fi

    cmd=("$manage_bin" upgrade --full --version "$req_version" --yes)
    if [[ -n $req_pkg_dir || -n $req_pkg_file ]]; then
        if [[ ! $req_pkg_dir =~ ^[A-Za-z0-9_-]{4,64}$ || ! $req_pkg_file =~ ^policygate-v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?-linux-(amd64|arm64)\.tar\.gz$ ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "离线更新包路径参数非法" "$req_source" false "预下载更新包路径校验失败"
            exit 1
        fi
        dl_root="$updater_dir/downloads"
        dl_dir="$dl_root/$req_pkg_dir"
        dl_pkg="$dl_dir/$req_pkg_file"
        pkg_cleanup_dir="$dl_dir"
        if [[ ! -d $dl_root || -L $dl_root || $(stat -c %u "$dl_root") != 0 || ! -d $dl_dir || -L $dl_dir || $(stat -c %u "$dl_dir") != 0 || ! -f $dl_pkg || -L $dl_pkg || $(stat -c %u "$dl_pkg") != 0 ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "预下载更新包不完整" "$req_source" false "未找到有效的预下载更新包"
            exit 1
        fi

        # root 侧独立向官方 GitHub Releases 拉取 SHA256SUMS 并核验压缩包，防止面板侧伪造包与校验文件
        write_status "$req_id" "upgrade" "running" "$req_version" 50 "正在从官方源独立核验更新包 SHA256..." "$req_source" false ""
        verify_dir=$(mktemp -d /run/policygate-verify.XXXXXXXX)
        chmod 700 "$verify_dir"
        if ! fetch_official_sums "$req_version" "$verify_dir/SHA256SUMS"; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "无法从官方源独立获取 SHA256SUMS 校验文件" "$req_source" false "独立拉取官方 SHA256SUMS 失败"
            exit 1
        fi
        expected_sha=$(awk -v name="$req_pkg_file" '{f=$2; sub(/^\*/, "", f); if (f==name) print $1}' "$verify_dir/SHA256SUMS" | head -n 1)
        if [[ ! $expected_sha =~ ^[[:xdigit:]]{64}$ ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "官方 SHA256SUMS 中未找到目标更新包摘要" "$req_source" false "官方校验清单缺少目标文件摘要"
            exit 1
        fi
        cp -- "$dl_pkg" "$verify_dir/$req_pkg_file"
        if ! printf '%s  %s\n' "$expected_sha" "$verify_dir/$req_pkg_file" | sha256sum -c - >/dev/null 2>&1; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "更新包未通过官方 SHA256 独立校验，已拒绝安装" "$req_source" false "独立 SHA256 校验不一致"
            exit 1
        fi

        cmd=("$manage_bin" upgrade --full --version "$req_version" --package "$verify_dir/$req_pkg_file" --yes)
        write_status "$req_id" "upgrade" "running" "$req_version" 65 "正在预检现网配置、备份并原子切换版本（面板与网关将短暂重启数秒）..." "$req_source" false ""
    else
        write_status "$req_id" "upgrade" "running" "$req_version" 30 "正在下载校验更新包并原子切换版本（面板与网关将短暂重启数秒）..." "$req_source" false ""
    fi

    if "${cmd[@]}" >"$run_log" 2>&1; then
        write_status "$req_id" "upgrade" "succeeded" "$req_version" 100 "更新完成" "$req_source" false ""
        exit 0
    else
        rolled=false
        if grep -Fq "Rollback healthy" "$run_log"; then
            rolled=true
        fi
        err_line=$(grep -E 'PolicyGate:|Activation failed|Rollback healthy|failed readiness' "$run_log" | tail -n 1 || true)
        [[ -n $err_line ]] || err_line=$(tail -n 1 "$run_log" || true)
        [[ -n $err_line ]] || err_line="升级执行失败，请查看 journalctl -u policygate-updater"
        err_line=${err_line:0:220}
        if [[ $rolled == true ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "新版本健康检查未通过，已自动回退到上一版本" "$req_source" true "$err_line"
        else
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "升级失败，服务保持原版本不变" "$req_source" false "$err_line"
        fi
        exit 1
    fi
elif [[ $req_action == rollback ]]; then
    if [[ ! $req_snapshot =~ ^[0-9]{8}T[0-9]{15}Z$ ]]; then
        write_status "$req_id" "rollback" "failed" "$req_snapshot" 0 "回退快照标识非法" "$req_source" false "快照名称格式非法"
        exit 1
    fi
    write_status "$req_id" "rollback" "running" "$req_snapshot" 55 "正在校验历史快照并原子切回上一版本（面板与网关将短暂重启数秒）..." "$req_source" false ""
    if "$manage_bin" rollback --to "$req_snapshot" >"$run_log" 2>&1; then
        write_status "$req_id" "rollback" "succeeded" "$req_snapshot" 100 "已无损回退至历史快照" "$req_source" true ""
        exit 0
    else
        err_line=$(grep -E 'PolicyGate:|Snapshot damaged|failed readiness' "$run_log" | tail -n 1 || true)
        [[ -n $err_line ]] || err_line=$(tail -n 1 "$run_log" || true)
        [[ -n $err_line ]] || err_line="回退执行失败，请查看 journalctl -u policygate-updater"
        err_line=${err_line:0:220}
        write_status "$req_id" "rollback" "failed" "$req_snapshot" 0 "版本回退失败" "$req_source" false "$err_line"
        exit 1
    fi
elif [[ $req_action == kernel_upgrade ]]; then
    req_ver_clean=${req_version#v}
    target_tag="v$req_ver_clean"
    if [[ ! $req_ver_clean =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$req_version" 0 "内核版本号格式不合法" "$req_source" false "内核版本号格式非法"
        exit 1
    fi
    case $(uname -m) in
        x86_64) host_arch=amd64 ;;
        aarch64|arm64) host_arch=arm64 ;;
        *)
            write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "不支持的系统架构" "$req_source" false "不支持的架构 $(uname -m)"
            exit 1 ;;
    esac
    want_archive="sing-box-${req_ver_clean}-linux-${host_arch}-musl.tar.gz"
    if [[ ! $req_kernel_dir =~ ^[A-Za-z0-9_-]{4,64}$ || $req_archive_file != "$want_archive" || ! $req_archive_sha256 =~ ^[[:xdigit:]]{64}$ || ! $req_kernel_sha256 =~ ^[[:xdigit:]]{64}$ ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "预下载内核参数校验失败" "$req_source" false "内核更新请求参数非法"
        exit 1
    fi

    kdl_root="$updater_dir/kernel-downloads"
    kdl_dir="$kdl_root/$req_kernel_dir"
    kdl_archive="$kdl_dir/$req_archive_file"
    pkg_cleanup_dir="$kdl_dir"
    if [[ ! -d $kdl_root || -L $kdl_root || $(stat -c %u "$kdl_root") != 0 || ! -d $kdl_dir || -L $kdl_dir || $(stat -c %u "$kdl_dir") != 0 || ! -f $kdl_archive || -L $kdl_archive || $(stat -c %u "$kdl_archive") != 0 ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "预下载内核压缩包不存在或属主异常" "$req_source" false "未找到有效的预下载内核归档"
        exit 1
    fi
    arc_size=$(stat -c %s "$kdl_archive" 2>/dev/null || echo 0)
    if [[ ! $arc_size =~ ^[0-9]+$ ]] || (( arc_size <= 0 || arc_size > max_kernel_archive_bytes )); then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档大小超出安全上限" "$req_source" false "内核归档大小非法"
        exit 1
    fi

    # 全部供应链校验与解包在停止/重启网关之前完成，杜绝代理自举死锁
    write_status "$req_id" "kernel_upgrade" "running" "$target_tag" 50 "正在从官方 GitHub API 独立核验 sing-box 资产摘要..." "$req_source" false ""
    verify_dir=$(mktemp -d /run/policygate-verify.XXXXXXXX)
    chmod 700 "$verify_dir"
    if ! fetch_official_singbox_release "$req_ver_clean" "$verify_dir/release.json"; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "无法从官方源独立获取 sing-box Release 摘要" "$req_source" false "独立拉取官方 sing-box Release 失败"
        exit 1
    fi
    official_digest=$(extract_asset_sha256_digest "$verify_dir/release.json" "$want_archive" || true)
    if [[ ! $official_digest =~ ^[[:xdigit:]]{64}$ ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "官方 Release 缺少合法的 sha256 资产摘要，已拒绝安装" "$req_source" false "官方 asset.digest 缺失或格式非法"
        exit 1
    fi
    if [[ ${official_digest,,} != "${req_archive_sha256,,}" ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "归档摘要与官方 Release 不一致，已拒绝安装" "$req_source" false "归档 SHA256 与官方 digest 不一致"
        exit 1
    fi

    cp -- "$kdl_archive" "$verify_dir/$want_archive"
    if ! printf '%s  %s\n' "$official_digest" "$verify_dir/$want_archive" | sha256sum -c - >/dev/null 2>&1; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档未通过 SHA256 校验，已拒绝安装" "$req_source" false "独立 SHA256 校验失败"
        exit 1
    fi

    # 严格校验 tar 条目：拒绝符号链接/硬链接/设备文件/绝对路径/路径穿越，仅提取单一 sing-box 二进制
    if ! tar -tvzf "$verify_dir/$want_archive" | awk '!/^[-d]/ {bad=1} END{exit bad}'; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档包含非法链接或特殊文件，已拒绝安装" "$req_source" false "tar 条目类型校验失败"
        exit 1
    fi
    tar_entries=$(tar -tzf "$verify_dir/$want_archive")
    if grep -Eq '(^/|^\.\./|/\.\./|/\.\.$)' <<< "$tar_entries"; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档包含非法路径穿越，已拒绝安装" "$req_source" false "tar 路径安全校验失败"
        exit 1
    fi
    sb_entries=$(awk '($0 ~ /(^|\/)sing-box$/) {print}' <<< "$tar_entries")
    if [[ $(printf '%s\n' "$sb_entries" | sed '/^$/d' | wc -l) != 1 ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档中未找到唯一的 sing-box 二进制" "$req_source" false "tar 归档中 sing-box 条目异常"
        exit 1
    fi
    mkdir -p "$verify_dir/extract"
    tar --no-same-owner -xzf "$verify_dir/$want_archive" -C "$verify_dir/extract" -- "$sb_entries"
    extracted_bin="$verify_dir/extract/$sb_entries"
    if [[ ! -f $extracted_bin || -L $extracted_bin ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "提取的 sing-box 二进制无效" "$req_source" false "提取产物不是常规文件"
        exit 1
    fi
    chmod 755 "$extracted_bin"
    if ! printf '%s  %s\n' "${req_kernel_sha256,,}" "$extracted_bin" | sha256sum -c - >/dev/null 2>&1; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "解包出的 sing-box 摘要与预期不一致" "$req_source" false "内核二进制 SHA256 不一致"
        exit 1
    fi

    runtime_mode="stack"
    if [[ -f "$etc_dir/mode" && ! -L "$etc_dir/mode" ]]; then
        _mode_val=$(tr -d '[:space:]' < "$etc_dir/mode" 2>/dev/null || true)
        if [[ $_mode_val == aio || $_mode_val == stack ]]; then
            runtime_mode=$_mode_val
        fi
    fi
    current_target_tag=$target_tag
    if [[ $runtime_mode == aio ]]; then
        write_status "$req_id" "kernel_upgrade" "running" "$target_tag" 72 "校验通过，正在执行配置预检并重启 AIO 一体化服务切换内核（面板将短暂断连数秒后自动恢复）..." "$req_source" false ""
    else
        write_status "$req_id" "kernel_upgrade" "running" "$target_tag" 72 "校验通过，正在执行配置预检并仅重启网关切换内核（面板保持在线）..." "$req_source" false ""
    fi
    if "$manage_bin" kernel-install --file "$extracted_bin" --version "$req_ver_clean" --sha256 "$req_kernel_sha256" >"$run_log" 2>&1; then
        write_status "$req_id" "kernel_upgrade" "succeeded" "$target_tag" 100 "sing-box 内核已更新至 $target_tag" "$req_source" false ""
        exit 0
    else
        write_kernel_failure_status "kernel_upgrade" "$target_tag" "$run_log"
        exit 1
    fi
else
    req_ver_clean=${req_version#v}
    target_tag="v$req_ver_clean"
    current_target_tag=$target_tag
    if [[ ! $req_ver_clean =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        write_status "$req_id" "kernel_rollback" "failed" "$req_version" 0 "目标历史内核版本格式非法" "$req_source" false "目标版本号格式非法"
        exit 1
    fi
    runtime_mode="stack"
    if [[ -f "$etc_dir/mode" && ! -L "$etc_dir/mode" ]]; then
        _mode_val=$(tr -d '[:space:]' < "$etc_dir/mode" 2>/dev/null || true)
        if [[ $_mode_val == aio || $_mode_val == stack ]]; then
            runtime_mode=$_mode_val
        fi
    fi
    if [[ $runtime_mode == aio ]]; then
        write_status "$req_id" "kernel_rollback" "running" "$target_tag" 55 "正在执行 sing-box check 预检并切回历史内核（AIO 模式下将重启一体化服务，面板将短暂断连数秒后自动恢复）..." "$req_source" false ""
    else
        write_status "$req_id" "kernel_rollback" "running" "$target_tag" 55 "正在执行 sing-box check 预检并切换历史内核（仅重启网关，面板保持在线）..." "$req_source" false ""
    fi
    if "$manage_bin" kernel-rollback --version "$req_ver_clean" >"$run_log" 2>&1; then
        write_status "$req_id" "kernel_rollback" "succeeded" "$target_tag" 100 "sing-box 内核已回滚至 $target_tag" "$req_source" true ""
        exit 0
    else
        write_kernel_failure_status "kernel_rollback" "$target_tag" "$run_log"
        exit 1
    fi
fi
