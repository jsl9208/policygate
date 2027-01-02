#!/usr/bin/env bash
# ==============================================================================
# PolicyGate Native Gateway Safe Kernel Upgrade & Rollback Guard
# ==============================================================================
# Upgrades the selected gateway or AIO image with:
#   1. Zero-impact read-only preflight (`docker run --rm --network none|host --cap-drop ALL ... sing-box check`)
#      against the live `gateway-state` volume before touching any running container.
#   2. Verified HA handoff, state recording (.gateway-upgrade.prev) and a
#      single-service rollout (docker compose up -d --no-deps).
#   3. Automatic health verification (`healthy` within `--health-timeout` seconds)
#      with instant automatic rollback to the previous image ID and Compose inputs on failure.
#   4. One-click manual rollback via `--rollback`.
# ==============================================================================
set +ax  # Never export or trace credentials, including with bash -a / -x.
set -euo pipefail
umask 077
PROJECT=""

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.stack.yml}"
COMPOSE_FILES=()
RESOLVED_COMPOSE_FILES=()
ENV_FILE="${ENV_FILE:-}"
ALLOW_NO_ENV_FILE=0
IMAGE_REPO=""
TARGET_TAG=""
STATE_VOLUME="${GATEWAY_STATE_VOLUME:-}"
CONFIG_PATH="/var/lib/policygate-gateway/config.json"
PREFLIGHT_NETWORK="${GATEWAY_PREFLIGHT_NETWORK:-auto}"
HEALTH_TIMEOUT=30
STATE_FILE=".gateway-upgrade.prev"
SKIP_PULL=0
DRY_RUN=0
ROLLBACK_MODE=0
SERVICE_NAME=""
PANEL_URL=""
PANEL_TOKEN_FILE=""
unset PANEL_TOKEN
SKIP_HA_DRAIN=0
HA_DRAINED=0
ROLLOUT_STARTED=0

usage() {
  cat <<'EOF'
Usage:
  scripts/upgrade-gateway.sh --target-tag <tag> [options]
  scripts/upgrade-gateway.sh --image <repository:tag> [options]
  scripts/upgrade-gateway.sh <tag> [options]
  scripts/upgrade-gateway.sh --rollback [options]

Options:
  --target-tag <tag>                Target gateway image tag (e.g. 2.7.0)
  --rollback                        Roll back gateway to the snapshot recorded in state file
  --image <ref>                     Tagged image or repository with --target-tag (default: GATEWAY_IMAGE or AIO_IMAGE)
  -f, --compose, --compose-file <path>
                                    Docker Compose file (repeatable; default: docker-compose.stack.yml)
  --override-file <path>            Additional Compose override file path (repeatable; e.g. docker-compose.lxc-override.yml)
  --env-file <path>                 Defaults to .env.stack, .env.gateway or .env.aio beside the base Compose file
  --allow-no-env-file               Allow a missing env file only when supplying the required settings another way
  --service <name>                  Compose service (default: gateway, or policygate for AIO)
  --panel-url <url>                 HA panel base URL (required on an active standalone gateway)
  --panel-token-file <path>         Read the admin token from a file instead of ADMIN_TOKEN / ADMIN_AUTH_TOKEN
  --skip-ha-drain                   Bypass HA checks and handoff (risk of service interruption)
  --state-volume <vol>              Docker volume name or host path mounted at /var/lib/policygate-gateway
  --config-path <path>              Config path inside container (default: /var/lib/policygate-gateway/config.json)
  --preflight-network <auto|none|host>
                                    Network mode for read-only sing-box check preflight (default: auto;
                                    tries none first and falls back to host on Docker 29 + unprivileged LXC sysctl restriction)
  --health-timeout <sec>            Seconds to wait for readiness (default: 30)
  --state-file <path>               Private snapshot pointer record path (default: .gateway-upgrade.prev)
  --skip-pull                       Skip `docker pull` (use local image)
  --dry-run                         Run read-only preflight check only without switching containers
  -h, --help                        Show this help message

An active HA gateway requires jq and curl on the host. The script only resumes
a node it drained itself and never requests a switchback.
EOF
}

log_info() {
  printf '[upgrade-gateway] %s\n' "$*"
}

log_err() {
  printf '[upgrade-gateway] ERROR: %s\n' "$*" >&2
}

read_env_var() {
  local file="$1"
  local key="$2"
  if [[ ! -f "$file" ]]; then
    return 0
  fi
  # Parse literal values only. Never source a deployment's env file.
  awk -v key="$key" '
    $0 ~ "^[[:space:]]*(export[[:space:]]+)?" key "[[:space:]]*=" {
      sub(/^[^=]*=[[:space:]]*/, "")
      sub(/[[:space:]]+$/, "")
      if (match($0, /^".*"|^\047.*\047/)) value = substr($0, 2, RLENGTH-2)
      else { sub(/[[:space:]]+#.*/, ""); value = $0 }
    }
    END { printf "%s", value }
  ' "$file"
}

# Isolate cleanup from the rollout EXIT trap, including during manual rollback.
atomic_replace() (
  local dest="$1" template="$2"
  # Bash 3 drops function locals before the subshell EXIT trap runs.
  ATOMIC_TMP=""
  shift 2
  trap 'if [[ -n "$ATOMIC_TMP" ]]; then rm -f -- "$ATOMIC_TMP"; fi' EXIT
  trap 'exit 1' INT TERM HUP
  ATOMIC_TMP="$(mktemp "$template")" || exit 1
  "$@" "$ATOMIC_TMP" || exit 1
  mv "$ATOMIC_TMP" "$dest" || exit 1
  ATOMIC_TMP=""
)

write_env_var() {
  local dir
  dir="$(dirname "$1")"
  mkdir -p "$dir"
  atomic_replace "$1" "$dir/.env.upgrade.XXXXXX" render_env "$@"
}

render_env() {
  local file="$1"
  local key="$2"
  local val="$3"
  local tmp="$4"
  if [[ -f "$file" ]]; then
    awk -v k="$key" -v v="$val" '
      BEGIN { updated = 0 }
      $0 ~ "^[[:space:]]*(export[[:space:]]+)?" k "[[:space:]]*=" {
        print k "=" v
        updated = 1
        next
      }
      { print }
      END {
        if (!updated) {
          print k "=" v
        }
      }
    ' "$file" > "$tmp"
  else
    printf '%s=%s\n' "$key" "$val" > "$tmp"
  fi
}

resolve_compose_files() {
  RESOLVED_COMPOSE_FILES=()
  if (( ${#COMPOSE_FILES[@]} > 0 )); then
    RESOLVED_COMPOSE_FILES+=("${COMPOSE_FILES[@]}")
  else
    RESOLVED_COMPOSE_FILES+=("$COMPOSE_FILE")
  fi
}

# The base file determines the image variables and probe even for a renamed
# service. Rollback calls this again with the snapshot's ordered file list.
resolve_deployment() {
  local base="${RESOLVED_COMPOSE_FILES[0]}" dir="" default_env
  [[ "$base" != */* ]] || dir="${base%/*}/"
  case "${base##*/}" in
    docker-compose.aio.yml)     DEPLOYMENT=aio;     default_env=.env.aio ;;
    docker-compose.gateway.yml) DEPLOYMENT=gateway; default_env=.env.gateway ;;
    docker-compose.stack.yml)   DEPLOYMENT=stack;   default_env=.env.stack ;;
    *)                          DEPLOYMENT=custom;  default_env=.env ;;
  esac
  ENV_FILE="${ENV_FILE:-${dir}${default_env}}"
  if [[ "$DEPLOYMENT" == aio ]]; then
    SERVICE_NAME="${SERVICE_NAME:-policygate}"
    HEALTH_CMD=(/usr/local/bin/policygate healthcheck)
  else
    SERVICE_NAME="${SERVICE_NAME:-gateway}"
    HEALTH_CMD=(/usr/local/bin/gateway-ctl -healthcheck)
  fi
  [[ "$SERVICE_NAME" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] || {
    log_err "Invalid Compose service name."
    return 1
  }
}

require_compose_files() {
  local f
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    if [[ ! -f "$f" ]]; then
      log_err "Compose file not found: ${f}"
      exit 1
    fi
  done
}

compose_cmd() {
  local args=(docker compose)
  if [[ -n "$PROJECT" ]]; then args+=(-p "$PROJECT"); fi
  local f
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    args+=(-f "$f")
  done
  if [[ -f "$ENV_FILE" ]]; then
    args+=(--env-file "$ENV_FILE")
  elif (( !ALLOW_NO_ENV_FILE )); then
    log_err "Compose env file not found: $ENV_FILE"
    return 1
  fi
  "${args[@]}" "$@"
}

detect_state_volume() {
  if [[ -n "$STATE_VOLUME" ]]; then
    printf '%s' "$STATE_VOLUME"
    return 0
  fi
  local cid mount_name
  cid="$(gateway_id)" || return 1
  mount_name="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/policygate-gateway"}}{{if .Name}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}' "$cid")" || return 1
  [[ -n "$mount_name" ]] || return 1
  printf '%s' "$mount_name"
}

# A rollout must operate on exactly the Compose service that supplied the
# preflight volume. Never accept an unrelated container found by name.
gateway_id() {
  local cid
  cid="$(compose_cmd ps -q "$@" "$SERVICE_NAME")" || return 1
  [[ -n "$cid" && "$cid" != *$'\n'* ]] || return 1
  printf '%s' "$cid"
}

rendered_service_image() {
  local rendered
  rendered="$(compose_cmd config --images "$SERVICE_NAME")" || return 1
  if [[ "$rendered" != *$'\n'* ]]; then
    printf '%s' "$rendered"
    return 0
  fi
  # Compose config --images <service> includes depends_on services; extract only $SERVICE_NAME.
  if command -v jq >/dev/null 2>&1; then
    rendered="$(compose_cmd config --format json | jq -er --arg svc "$SERVICE_NAME" '.services[$svc].image // empty')" || return 1
  else
    rendered="$(compose_cmd config | awk -v svc="$SERVICE_NAME" '
      /^services:$/ { in_svc=1; next }
      in_svc && /^[^ ]/ { exit }
      in_svc && $0 == "  " svc ":" { found=1; next }
      found && /^  [^ ]/ { exit }
      found && /^    image:[[:space:]]*/ { sub(/^    image:[[:space:]]*/, ""); gsub(/^["\047]|["\047]$/, ""); print; exit }
    ')" || return 1
  fi
  [[ -n "$rendered" && "$rendered" != *$'\n'* ]] || return 1
  printf '%s' "$rendered"
}

verify_rendered_image() {
  local rendered
  rendered="$(rendered_service_image)" || return 1
  if [[ "$rendered" != "$1" ]]; then
    log_err "Rendered gateway image '$rendered' differs from '$1'. Check overrides and exported variables."
    return 1
  fi
}

valid_deployment_identity() {
  [[ "$OLD_REF" =~ ^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$ && "$OLD_ID" =~ ^sha256:[a-zA-Z0-9_-]+$ &&
     "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]]
}

wait_gateway_healthy() {
  local expected="$1" expected_ref="$2" cid id ref state restarts health sample
  local restarting=0 once="${3:-0}"
  local deadline=$((SECONDS + HEALTH_TIMEOUT))
  while (( SECONDS < deadline )); do
    # Compose ps hides exited containers by default. Inspect one coherent
    # sample so a restart between individual queries cannot look healthy.
    if cid="$(gateway_id --all)"; then
      sample="$(docker inspect --format '{{.Image}} {{.Config.Image}} {{.State.Status}} {{.RestartCount}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid")" || return 1
      read -r id ref state restarts health <<< "$sample"
      if [[ "$ref" != "$expected_ref" ]]; then
        log_err "Running gateway reference $ref differs from $expected_ref."
        return 1
      fi
      if [[ "$id" != "$expected" ]]; then
        log_err "Running gateway image ID $id differs from expected $expected."
        return 1
      fi
      [[ "$restarts" =~ ^[0-9]+$ ]] || { log_err "Invalid Docker restart count."; return 1; }
      if [[ "$state" == restarting ]]; then restarting=$((restarting + 1)); else restarting=0; fi
      if [[ "$state" == exited || "$state" == dead ]] || (( restarts >= 2 || restarting >= 2 )); then
        log_err "Gateway $cid crashed (state=$state, restarts=$restarts)."
        return 1
      fi
      # A cached healthy result alone can mask an escape-hatch 503.
      if [[ "$state" == running && "$restarts" == 0 && ( "$health" == healthy || "$health" == none ) ]] &&
         docker exec "$cid" "${HEALTH_CMD[@]}" && (( SECONDS < deadline )); then
        log_info "Gateway $cid ready with image $expected."
        return 0
      fi
    else
      restarting=0
    fi
    (( once == 0 )) || return 1
    (( SECONDS < deadline )) && sleep 1
  done
  log_err "Gateway readiness timed out after ${HEALTH_TIMEOUT}s."
  return 1
}

resolve_panel() {
  local host port
  if [[ -z "$PANEL_URL" ]]; then
    if [[ "$DEPLOYMENT" != stack && "$DEPLOYMENT" != aio ]]; then
      log_err "Active gateway requires --panel-url for a safe HA handoff."
      return 1
    fi
    host="$(read_env_var "$ENV_FILE" PANEL_BIND_IP)"
    case "$host" in
      ""|0.0.0.0) host=127.0.0.1 ;;
      ::|'[::]') host='[::1]' ;;
      *:*) host="${host#[}"; host="[${host%]}]" ;;
    esac
    port="$(read_env_var "$ENV_FILE" POLICYGATE_PORT)"
    [[ -n "$port" ]] || port="$(read_env_var "$ENV_FILE" PANEL_PORT)"
    PANEL_URL="http://${host}:${port:-8080}"
  fi
  PANEL_URL="${PANEL_URL%/}"
  if ! [[ "$PANEL_URL" =~ ^https?://([a-zA-Z0-9._-]+|\[[a-fA-F0-9:]+\])(:[0-9]+)?(/[-a-zA-Z0-9._/]+)?$ ]]; then
    log_err "Invalid panel address. Supply --panel-url with an HTTP(S) base URL."
    return 1
  fi
  if [[ -n "$PANEL_TOKEN_FILE" ]]; then
    if [[ ! -f "$PANEL_TOKEN_FILE" || ! -r "$PANEL_TOKEN_FILE" ]]; then
      log_err "Cannot read --panel-token-file."
      return 1
    fi
    PANEL_TOKEN="$(<"$PANEL_TOKEN_FILE")"
    PANEL_TOKEN="${PANEL_TOKEN%$'\r'}"
  else
    PANEL_TOKEN="$(read_env_var "$ENV_FILE" ADMIN_TOKEN)"
    [[ -n "$PANEL_TOKEN" ]] || PANEL_TOKEN="$(read_env_var "$ENV_FILE" ADMIN_AUTH_TOKEN)"
  fi
  if [[ -z "$PANEL_TOKEN" || "$PANEL_TOKEN" == *[[:cntrl:]]* ]]; then
    log_err "Missing or invalid panel admin token. Supply --panel-token-file."
    return 1
  fi
  # Escape curl's double-quoted config syntax after rejecting control bytes.
  PANEL_TOKEN="${PANEL_TOKEN//\\/\\\\}"
  PANEL_TOKEN="${PANEL_TOKEN//\"/\\\"}"
}

panel_request() {
  local action="$1" timeout="${2:-5}" response code
  local args=(-X GET)
  if [[ "$action" != status ]]; then
    args=(-X POST -H 'Content-Type: application/json' --data "$HA_BODY")
  fi
  # -q disables .curlrc (including traces and redirects). Keep credentials
  # out of argv, the environment, diagnostics and any response we print.
  if ! response="$(printf 'header = "Authorization: Bearer %s"\n' "$PANEL_TOKEN" |
    curl -q -s --globoff --noproxy '*' --connect-timeout 2 --max-time "$timeout" -K - \
      "${args[@]}" -w $'\n%{http_code}' "$PANEL_URL/api/ha/$action" 2>/dev/null)"; then
    log_err "HA panel request failed or timed out (/api/ha/$action)."
    return 1
  fi
  code="${response##*$'\n'}"
  PANEL_RESPONSE="${response%$'\n'*}"
  if [[ "$code" != 200 ]]; then
    [[ "$code" =~ ^[0-9]{3}$ ]] || code=unknown
    log_err "HA panel refused /api/ha/$action (HTTP $code)."
    return 1
  fi
  if [[ "$action" != status ]] && ! jq -se 'length == 1 and .[0].ok == true' >/dev/null 2>&1 <<< "$PANEL_RESPONSE"; then
    log_err "HA panel did not confirm $action. Check the node in the panel."
    return 1
  fi
}

identify_local_node() {
  local status="$1" rc="$2"
  # Older single-node images have no HA command. Do not silently bypass
  # an actual control socket or authentication error on an HA-capable image.
  if (( rc == 127 )) || [[ "$status" == *'flag provided but not defined: -json'* ]]; then HA_NODE="skip:"; return 0; fi
  if (( rc != 0 )); then
    log_err "Cannot query local HA status. Check the gateway control socket and token."
    return 1
  fi
  # HAStatus encodes state first. Avoid external dependencies for the
  # ordinary disabled, standby and maintenance cases.
  if [[ -z "$status" || "$status" == '{}' || "$status" == null ||
        "$status" =~ ^[[:space:]]*\{[[:space:]]*\"state\"[[:space:]]*:[[:space:]]*\"(disabled|standby|shadow_standby|maintenance_drain|init|pre_active|failover_test)\" ]]; then
    HA_NODE="skip:"; return 0
  fi
  command -v jq >/dev/null || { log_err "jq is required to verify HA status."; return 1; }
  if ! HA_NODE="$(jq -ser '
      select(length == 1) | .[0] |
      if .state == "active" then .node_id | select(type == "string" and test("^[a-zA-Z0-9_.-]+$"))
      elif (.state | type) == "string" then "skip:" else empty end
    ' 2>/dev/null <<< "$status")"; then
    log_err "Invalid local HA status or missing active node_id."
    return 1
  fi
}

drain_if_active() {
  local status rc=0 peer deadline remaining
  if (( SKIP_HA_DRAIN )); then
    log_info "Skipping HA handoff (--skip-ha-drain)."
    return 0
  fi
  status="$(docker exec "$CID" policygate ha-status --json 2>&1)" || rc=$?
  if [[ "$DEPLOYMENT" == aio && "$rc" != 0 ]]; then
    # Embedded gateways normally have no control socket. Never read the PSK.
    local config
    config="$(docker exec "$CID" sh -c '[ -e "$1" ] && echo present || echo absent' _ "${CONFIG_PATH%/*}/ha-config.json")" || {
      log_err "Cannot check AIO HA configuration."
      return 1
    }
    case "$config" in
      absent) return 0 ;;
      present) HA_NODE=gw-primary ;;
      *) log_err "Unexpected AIO HA configuration check result."; return 1 ;;
    esac
  else
    identify_local_node "$status" "$rc"
    [[ "$HA_NODE" != "skip:" ]] || return 0
  fi
  command -v jq >/dev/null || { log_err "jq is required to verify HA status."; return 1; }
  command -v curl >/dev/null || { log_err "curl is required for HA handoff."; return 1; }
  resolve_panel
  panel_request status
  if [[ "$DEPLOYMENT" == aio && "$rc" != 0 ]]; then
    local state
    if ! state="$(jq -ser --arg id "$HA_NODE" '
        select(length == 1) | .[0] |
        if .config.enabled == false then "disabled"
        elif .config.enabled == true then
          .gateways | select(type == "array") | map(select(.gateway_id == $id))
          | select(length == 1) | .[0].state | select(type == "string" and length > 0)
        else empty end
      ' 2>/dev/null <<< "$PANEL_RESPONSE")"; then
      log_err "Invalid AIO panel HA status."
      return 1
    fi
    [[ "$state" == active ]] || return 0
  fi
  HA_BODY="$(jq -cn --arg id "$HA_NODE" '{gateway_id:$id}')"
  if ! peer="$(jq -ser --arg id "$HA_NODE" '
      select(length == 1) | .[0]
      | select(.config.enabled == true and (.active_gateway_id // $id) == $id)
      | .gateways | select(length == 2 and any(.[]; .gateway_id == $id and .state == "active"))
      | .[] | select(.gateway_id != $id and .online == true and .state == "standby"
          and .local_healthy == true and .witness_ok == true)
      | .gateway_id | select(type == "string" and length > 0)
    ' 2>/dev/null <<< "$PANEL_RESPONSE")"; then
    log_err "HA disabled, active node mismatch or no healthy online standby with witness. Refusing to drain."
    return 1
  fi
  panel_request drain 35
  HA_DRAINED=1
  deadline=$((SECONDS + 6))
  while (( (remaining = deadline - SECONDS) > 0 )); do
    if panel_request status "$remaining" && jq -se --arg peer "$peer" '
        select(length == 1) | .[0]
        | select(.config.enabled == true and (.active_gateway_id // $peer) == $peer)
        | .config.vip_bindings as $vips
        | .gateways[] | select(.gateway_id == $peer and .online == true and .state == "active")
        | .vip_bindings | type == "array" and length > 0 and all(.[]; .bound == true)
          and ($vips == null or length == ($vips | length))
      ' >/dev/null 2>&1 <<< "$PANEL_RESPONSE" && (( SECONDS <= deadline )); then
      log_info "HA standby took over all VIPs."
      return 0
    fi
    (( SECONDS < deadline )) && sleep 1
  done
  log_err "HA standby did not take over all VIPs within 6s. Leaving the original container in place."
  return 1
}

resume_if_drained() {
  if (( HA_DRAINED )); then
    if ! panel_request resume 35; then
      log_err "Gateway is healthy but HA resume failed. Check $HA_NODE in the panel and resume it manually."
      return 1
    fi
    HA_DRAINED=0
    log_info "HA node $HA_NODE resumed standby duty."
  fi
}

absolute_path() {
  local dir
  dir="$(cd "$(dirname "$1")" && pwd -P)" || return 1
  printf '%s/%s\n' "$dir" "$(basename "$1")"
}

save_snapshot() {
  local root f i=0
  # Keep env contents outside the project, build context and panel mounts.
  root="${XDG_STATE_HOME:-$HOME/.local/state}/policygate"
  mkdir -p "$root"
  root="$(cd "$root" && pwd -P)"
  SNAPSHOT="$(mktemp -d "$root/gateway.XXXXXXXX")"
  printf '%s\n' "$OLD_REF" > "$SNAPSHOT/ref"
  printf '%s\n' "$OLD_ID" > "$SNAPSHOT/id"
  printf '%s\n' "$PROJECT" > "$SNAPSHOT/project"
  printf '%s\n' "$SERVICE_NAME" > "$SNAPSHOT/service"
  absolute_path "$ENV_FILE" > "$SNAPSHOT/env-path"
  if [[ -f "$ENV_FILE" ]]; then
    cp -p "$ENV_FILE" "$SNAPSHOT/env"
  else
    : > "$SNAPSHOT/env-absent"
  fi
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    absolute_path "$f" >> "$SNAPSHOT/files"
    cp -p "$f" "$SNAPSHOT/compose.$i"
    i=$((i + 1))
  done
  printf '%s\n' "$i" > "$SNAPSHOT/file-count"
  # Keep the original layers reachable after the old container is removed,
  # even for a same-tag replacement.
  docker image tag "$OLD_ID" "policygate-rollback:${OLD_ID#sha256:}"
  atomic_replace "$STATE_FILE" "${STATE_FILE}.XXXXXX" write_snapshot_path
  log_info "Saved gateway $OLD_REF ($OLD_ID) and Compose inputs in $SNAPSHOT."
}

write_snapshot_path() {
  printf '%s\n' "$SNAPSHOT" > "$1"
}

restore_file() {
  atomic_replace "$2" "${2}.XXXXXX" cp -p "$1"
}

# Validate all inputs before replacing even one live file. A missing backup
# must never be mistaken for an intentional --allow-no-env-file deployment.
load_snapshot() {
  local f i=0
  [[ "$SNAPSHOT" == /* && "$SNAPSHOT" != *$'\n'* && -d "$SNAPSHOT" && -O "$SNAPSHOT" && ! -L "$SNAPSHOT" ]] || return 1
  for f in ref id project env-path files; do
    [[ -s "$SNAPSHOT/$f" && -f "$SNAPSHOT/$f" ]] || return 1
  done
  OLD_REF="$(cat "$SNAPSHOT/ref")" || return 1
  OLD_ID="$(cat "$SNAPSHOT/id")" || return 1
  PROJECT="$(cat "$SNAPSHOT/project")" || return 1
  ENV_FILE="$(cat "$SNAPSHOT/env-path")" || return 1
  valid_deployment_identity || return 1
  [[ "$ENV_FILE" == /* && "$ENV_FILE" != *$'\n'* ]] || return 1
  [[ -f "$SNAPSHOT/env" || -f "$SNAPSHOT/env-absent" ]] || return 1
  RESOLVED_COMPOSE_FILES=()
  while IFS= read -r f; do
    [[ "$f" == /* && -f "$SNAPSHOT/compose.$i" ]] || return 1
    RESOLVED_COMPOSE_FILES+=("$f")
    i=$((i + 1))
  done < "$SNAPSHOT/files" || return 1
  (( i > 0 )) || return 1
  if [[ -f "$SNAPSHOT/file-count" || -f "$SNAPSHOT/service" ]]; then
    [[ -s "$SNAPSHOT/service" && -f "$SNAPSHOT/file-count" && "$(<"$SNAPSHOT/file-count")" == "$i" ]] || return 1
    SERVICE_NAME="$(<"$SNAPSHOT/service")"
    [[ -n "$SERVICE_NAME" ]] || return 1
  else
    # Snapshots predating service selection only supported gateway.
    SERVICE_NAME=gateway
  fi
  resolve_deployment
}

restore_snapshot() {
  local f i=0 actual changed=0
  if ! load_snapshot; then
    log_err "Invalid or incomplete rollback snapshot. Check $STATE_FILE and the private snapshot directory."
    return 1
  fi
  actual="$(docker image inspect --format '{{.Id}}' "$OLD_REF" 2>/dev/null)" || actual=""
  if [[ "$actual" != "$OLD_ID" ]]; then
    # A mutable tag may have moved during pull. Verify the retained layers
    # before retagging, even if the rollback tag itself was overwritten.
    actual="$(docker image inspect --format '{{.Id}}' "policygate-rollback:${OLD_ID#sha256:}" 2>/dev/null)" || actual=""
    if [[ "$actual" != "$OLD_ID" ]]; then
      [[ "$(docker image inspect --format '{{.Id}}' "$OLD_ID")" == "$OLD_ID" ]] || return 1
    fi
    docker image tag "$OLD_ID" "$OLD_REF" || return 1
    [[ "$(docker image inspect --format '{{.Id}}' "$OLD_REF")" == "$OLD_ID" ]] || return 1
  fi
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    if ! cmp -s "$SNAPSHOT/compose.$i" "$f"; then
      restore_file "$SNAPSHOT/compose.$i" "$f" || return 1
      changed=1
    fi
    i=$((i + 1))
  done
  if [[ -f "$SNAPSHOT/env" ]]; then
    if ! cmp -s "$SNAPSHOT/env" "$ENV_FILE"; then
      restore_file "$SNAPSHOT/env" "$ENV_FILE" || return 1
      changed=1
    fi
  else
    ALLOW_NO_ENV_FILE=1
    if [[ -f "$ENV_FILE" ]]; then
      rm -f "$ENV_FILE" || return 1
      changed=1
    fi
  fi
  # The previous deployment may have used shell interpolation differing from
  # the saved env. Pin its actual reference without editing the restored files.
  actual="$(rendered_service_image)" || return 1
  if [[ "$actual" != "$OLD_REF" ]]; then
    printf 'services:\n  "%s":\n    image: "%s"\n' "$SERVICE_NAME" "$OLD_REF" > "$SNAPSHOT/image.yml" || return 1
    RESOLVED_COMPOSE_FILES+=("$SNAPSHOT/image.yml")
  fi
  verify_rendered_image "$OLD_REF" || return 1
  if (( ROLLBACK_MODE && !changed )) && wait_gateway_healthy "$OLD_ID" "$OLD_REF" 1 >/dev/null 2>&1; then
    log_info "$SERVICE_NAME is already healthy on $OLD_REF ($OLD_ID)."
    return 0
  fi
  compose_cmd up -d --no-deps --no-build --pull never --force-recreate "$SERVICE_NAME" || return 1
  wait_gateway_healthy "$OLD_ID" "$OLD_REF" || return 1
  log_info "Restored $OLD_REF ($OLD_ID)."
}

original_gateway_healthy() {
  local sample id ref state restarts health
  [[ "$(gateway_id)" == "$CID" ]] || return 1
  sample="$(docker inspect --format '{{.Image}} {{.Config.Image}} {{.State.Status}} {{.RestartCount}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CID")" || return 1
  read -r id ref state restarts health <<< "$sample"
  [[ "$id" == "$OLD_ID" && "$ref" == "$OLD_REF" && "$state" == running &&
     ( "$health" == healthy || "$health" == none ) && "$restarts" =~ ^[0-9]+$ ]] &&
    (( restarts <= OLD_RESTARTS )) && docker exec "$CID" "${HEALTH_CMD[@]}"
}

abort_rollout() {
  trap - EXIT INT TERM
  if (( ROLLOUT_STARTED )); then
    log_err "Upgrade failed. Restoring the original deployment."
    if ! restore_snapshot; then
      log_err "CRITICAL: rollback failed. Inspect $SNAPSHOT and gateway readiness before resuming HA."
      exit 2
    fi
  elif (( HA_DRAINED )); then
    # A drain succeeded but takeover or snapshot creation failed. Never
    # recreate a container just to undo a handoff.
    if ! original_gateway_healthy; then
      log_err "Original gateway changed or unhealthy. Check HA before resuming manually."
      exit 2
    fi
  fi
  resume_if_drained || exit 2
  exit 1
}

run_singbox_check_container() {
  local net_mode="$1"
  local full_image="$2"
  local volume_src="$3"
  local cfg_path="$4"

  docker run --rm \
    --network "$net_mode" \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --entrypoint /usr/local/bin/sing-box \
    -v "${volume_src}:/var/lib/policygate-gateway:ro" \
    "$full_image" \
    check -c "$cfg_path"
}

run_preflight_check() {
  local full_image="$1"
  local volume_src="$2"
  local cfg_path="$3"

  if (( SKIP_PULL == 0 )); then
    log_info "Pulling target gateway image: ${full_image}"
    docker pull "$full_image"
  else
    log_info "Skipping docker pull (--skip-pull); verifying local image ${full_image}"
  fi

  if ! TARGET_ID="$(docker image inspect --format '{{.Id}}' "$full_image")" || [[ -z "$TARGET_ID" ]]; then
    log_err "Target image not found locally: ${full_image}"
    return 1
  fi

  full_image="$TARGET_ID"
  if [[ "$volume_src" != /* ]]; then
    if ! docker volume inspect "$volume_src" >/dev/null 2>&1; then
      log_err "Docker state volume not found: ${volume_src}"
      return 1
    fi
  elif [[ ! -d "$volume_src" ]]; then
    log_err "Host state directory not found: ${volume_src}"
    return 1
  fi

  if [[ "$PREFLIGHT_NETWORK" == "none" || "$PREFLIGHT_NETWORK" == "host" ]]; then
    log_info "Running zero-impact read-only preflight: sing-box check -c ${cfg_path} (volume=${volume_src}, network=${PREFLIGHT_NETWORK})"
    if ! run_singbox_check_container "$PREFLIGHT_NETWORK" "$full_image" "$volume_src" "$cfg_path"; then
      log_err "Preflight sing-box check FAILED for ${full_image}. Production gateway was NOT touched."
      return 1
    fi
    log_info "Preflight sing-box check PASSED for ${full_image}."
    return 0
  fi

  # auto mode: try --network none first; fall back to --network host ONLY on Docker 29 + unprivileged LXC sysctl restriction.
  log_info "Running zero-impact read-only preflight: sing-box check -c ${cfg_path} (volume=${volume_src}, network=none [auto])"
  local out=""
  local rc=0
  set +e
  out="$(run_singbox_check_container "none" "$full_image" "$volume_src" "$cfg_path" 2>&1)"
  rc=$?
  set -e

  if (( rc == 0 )); then
    if [[ -n "$out" ]]; then
      printf '%s\n' "$out"
    fi
    log_info "Preflight sing-box check PASSED for ${full_image}."
    return 0
  fi

  if printf '%s' "$out" | grep -Eiq 'ip_unprivileged_port_start|reopen fd'; then
    log_info "Detected Docker 29 / unprivileged LXC network namespace sysctl restriction (ip_unprivileged_port_start / reopen fd)."
    log_info "Retrying zero-privilege read-only static preflight with --network host --cap-drop ALL --security-opt no-new-privileges:true (sing-box check binds no ports)."
    if ! run_singbox_check_container "host" "$full_image" "$volume_src" "$cfg_path"; then
      log_err "Preflight sing-box check FAILED for ${full_image} (network=host fallback). Production gateway was NOT touched."
      return 1
    fi
    log_info "Preflight sing-box check PASSED for ${full_image} (via network=host fallback)."
    return 0
  fi

  if [[ -n "$out" ]]; then
    printf '%s\n' "$out" >&2
  fi
  log_err "Preflight sing-box check FAILED for ${full_image}. Production gateway was NOT touched."
  return 1
}

# ---------------- Argument Parsing ----------------

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-tag)
      [[ $# -ge 2 ]] || { log_err "--target-tag requires a value"; exit 2; }
      TARGET_TAG="$2"
      shift 2
      ;;
    --rollback)
      ROLLBACK_MODE=1
      shift
      ;;
    --image)
      [[ $# -ge 2 ]] || { log_err "--image requires a value"; exit 2; }
      IMAGE_REPO="$2"
      shift 2
      ;;
    -f|--compose|--compose-file)
      [[ $# -ge 2 ]] || { log_err "$1 requires a value"; exit 2; }
      COMPOSE_FILES+=("$2")
      shift 2
      ;;
    --override-file)
      [[ $# -ge 2 ]] || { log_err "--override-file requires a value"; exit 2; }
      if (( ${#COMPOSE_FILES[@]} == 0 )); then COMPOSE_FILES+=("$COMPOSE_FILE"); fi
      COMPOSE_FILES+=("$2")
      shift 2
      ;;
    --env-file|--service|--panel-url|--panel-token-file)
      [[ $# -ge 2 && -n "$2" ]] || { log_err "$1 requires a value"; exit 2; }
      case "$1" in
        --env-file) ENV_FILE="$2" ;;
        --service) SERVICE_NAME="$2" ;;
        --panel-url) PANEL_URL="$2" ;;
        --panel-token-file) PANEL_TOKEN_FILE="$2" ;;
      esac
      shift 2
      ;;
    --allow-no-env-file)
      ALLOW_NO_ENV_FILE=1
      shift
      ;;
    --skip-ha-drain)
      SKIP_HA_DRAIN=1
      shift
      ;;
    --state-volume)
      [[ $# -ge 2 ]] || { log_err "--state-volume requires a value"; exit 2; }
      STATE_VOLUME="$2"
      shift 2
      ;;
    --config-path)
      [[ $# -ge 2 ]] || { log_err "--config-path requires a value"; exit 2; }
      CONFIG_PATH="$2"
      shift 2
      ;;
    --preflight-network)
      [[ $# -ge 2 ]] || { log_err "--preflight-network requires a value"; exit 2; }
      PREFLIGHT_NETWORK="$2"
      shift 2
      ;;
    --health-timeout)
      [[ $# -ge 2 ]] || { log_err "--health-timeout requires a value"; exit 2; }
      HEALTH_TIMEOUT="$2"
      shift 2
      ;;
    --state-file)
      [[ $# -ge 2 ]] || { log_err "--state-file requires a value"; exit 2; }
      STATE_FILE="$2"
      shift 2
      ;;
    --skip-pull)
      SKIP_PULL=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      log_err "Unknown option: $1"
      usage >&2
      exit 2
      ;;
    *)
      if [[ -z "$TARGET_TAG" ]]; then
        TARGET_TAG="$1"
        shift
      else
        log_err "Unexpected positional argument: $1"
        usage >&2
        exit 2
      fi
      ;;
  esac
done

if ! [[ "$HEALTH_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  log_err "--health-timeout must be a positive integer (got: ${HEALTH_TIMEOUT})"
  exit 2
fi

case "$PREFLIGHT_NETWORK" in
  auto|none|host) ;;
  *)
    log_err "--preflight-network must be one of auto, none, host (got: ${PREFLIGHT_NETWORK})"
    exit 2
    ;;
esac

if (( ROLLBACK_MODE )); then
  if [[ ! -f "$STATE_FILE" || ! -r "$STATE_FILE" ]]; then
    log_err "Rollback state file missing or unreadable: $STATE_FILE. Run --rollback in the original deployment directory or supply --state-file."
    exit 2
  fi
  SNAPSHOT="$(<"$STATE_FILE")"
  if [[ -z "$SNAPSHOT" || "$SNAPSHOT" == *$'\n'* || ! -d "$SNAPSHOT" ]]; then
    log_err "Invalid rollback state file: $STATE_FILE. The snapshot pointer is corrupt or the directory is missing."
    exit 2
  fi
else
  resolve_compose_files
  resolve_deployment
  if [[ -e "$ENV_FILE" && ( ! -f "$ENV_FILE" || ! -r "$ENV_FILE" ) ]]; then
    log_err "Compose env file is not a readable regular file: $ENV_FILE."
    exit 1
  elif [[ ! -f "$ENV_FILE" ]] && (( !ALLOW_NO_ENV_FILE )); then
    log_err "Compose env file not found: $ENV_FILE. Supply --env-file or explicitly use --allow-no-env-file."
    exit 1
  fi
fi

if ! command -v docker >/dev/null 2>&1; then
  log_err "docker CLI is required but not found in PATH."
  exit 1
fi

if (( ROLLBACK_MODE )); then
  unset GATEWAY_IMAGE GATEWAY_IMAGE_TAG AIO_IMAGE
  if ! restore_snapshot; then
    log_err "Rollback failed. Check snapshot $STATE_FILE and gateway readiness."
    exit 2
  fi
  exit 0
fi

# A port in a registry address is not an image tag.
if [[ -z "$IMAGE_REPO" ]]; then
  if [[ "$DEPLOYMENT" == aio ]]; then
    IMAGE_REPO="${AIO_IMAGE:-$(read_env_var "$ENV_FILE" AIO_IMAGE)}"
    IMAGE_REPO="${IMAGE_REPO:-ghcr.io/jsl9208/policygate}"
  else
    IMAGE_REPO="${GATEWAY_IMAGE:-$(read_env_var "$ENV_FILE" GATEWAY_IMAGE)}"
    IMAGE_REPO="${IMAGE_REPO:-ghcr.io/jsl9208/policygate-gateway}"
  fi
  IMAGE_REPO="${IMAGE_REPO%@*}"
elif [[ "${IMAGE_REPO##*/}" == *:* ]]; then
  if [[ -n "$TARGET_TAG" && "$TARGET_TAG" != "${IMAGE_REPO##*:}" ]]; then
    log_err "Conflicting --image and --target-tag."
    exit 2
  fi
  TARGET_TAG="${IMAGE_REPO##*:}"
fi
if [[ "${IMAGE_REPO##*/}" == *:* ]]; then
  IMAGE_REPO="${IMAGE_REPO%:*}"
fi

# Use the env file consistently for both config rendering and recreation.
unset GATEWAY_IMAGE GATEWAY_IMAGE_TAG AIO_IMAGE

if [[ ! "$TARGET_TAG" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]]; then
  log_err "Supply --target-tag <tag>, --image <repository:tag> or --rollback."
  exit 2
fi
TARGET_FULL_IMAGE="${IMAGE_REPO}:${TARGET_TAG}"

if (( DRY_RUN == 0 )); then
  require_compose_files
  [[ ! -d "$STATE_FILE" ]] || { log_err "Rollback state file points to a directory: $STATE_FILE."; exit 1; }
  CID="$(gateway_id)" || { log_err "Expected one running Compose service: $SERVICE_NAME."; exit 1; }
  OLD_RESTARTS="$(docker inspect --format '{{.RestartCount}}' "$CID")"
  [[ "$OLD_RESTARTS" =~ ^[0-9]+$ ]] || { log_err "Invalid original restart count."; exit 1; }
  OLD_REF="$(docker inspect --format '{{.Config.Image}}' "$CID")"
  OLD_ID="$(docker inspect --format '{{.Image}}' "$CID")"
  PROJECT="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$CID")"
  valid_deployment_identity || { log_err "Cannot identify running deployment."; exit 1; }
  # Reject a pinned override before even pulling a mutable tag.
  if [[ "$DEPLOYMENT" == aio ]]; then
    AIO_IMAGE="$TARGET_FULL_IMAGE" verify_rendered_image "$TARGET_FULL_IMAGE"
  else
    GATEWAY_IMAGE="$TARGET_FULL_IMAGE" GATEWAY_IMAGE_TAG="$TARGET_TAG" verify_rendered_image "$TARGET_FULL_IMAGE"
  fi
  # A forgotten override changes more than the image. Require the actual
  # deployment's ordered inputs before saving a rollback snapshot.
  DEPLOYED_FILES="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$CID")"
  if [[ -n "$DEPLOYED_FILES" ]]; then
    CANONICAL_DEPLOYED=""
    IFS=',' read -r -a _deployed_arr <<< "$DEPLOYED_FILES"
    for f in "${_deployed_arr[@]}"; do
      if [[ -e "$f" ]]; then
        f="$(absolute_path "$f")"
      fi
      CANONICAL_DEPLOYED="${CANONICAL_DEPLOYED}${CANONICAL_DEPLOYED:+,}${f}"
    done
    DEPLOYED_FILES="$CANONICAL_DEPLOYED"
  fi
  REQUESTED_FILES=""
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    REQUESTED_FILES="${REQUESTED_FILES}${REQUESTED_FILES:+,}$(absolute_path "$f")"
  done
  if [[ -n "$DEPLOYED_FILES" && "$DEPLOYED_FILES" != "$REQUESTED_FILES" && "$DEPLOYED_FILES" != "$REQUESTED_FILES,"*/gateway.*/image.yml ]]; then
    log_err "Compose inputs differ from the running deployment. Supply the original ordered -f files: $DEPLOYED_FILES"
    exit 1
  fi
fi

RESOLVED_VOLUME="$(detect_state_volume)" || { log_err "Cannot identify gateway state. Pass --state-volume."; exit 1; }
run_preflight_check "$TARGET_FULL_IMAGE" "$RESOLVED_VOLUME" "$CONFIG_PATH"
if (( DRY_RUN == 1 )); then
  log_info "Dry-run complete. Preflight passed."
  exit 0
fi

[[ "$(gateway_id)" == "$CID" ]] || { log_err "Gateway changed during preflight."; exit 1; }
trap abort_rollout EXIT
trap 'exit 1' INT TERM
drain_if_active
[[ "$(gateway_id)" == "$CID" ]] || { log_err "Gateway changed during HA check."; exit 1; }
save_snapshot
ROLLOUT_STARTED=1
if [[ "$DEPLOYMENT" == aio ]]; then
  write_env_var "$ENV_FILE" AIO_IMAGE "$TARGET_FULL_IMAGE"
else
  write_env_var "$ENV_FILE" GATEWAY_IMAGE "$TARGET_FULL_IMAGE"
  write_env_var "$ENV_FILE" GATEWAY_IMAGE_TAG "$TARGET_TAG"
fi
verify_rendered_image "$TARGET_FULL_IMAGE"
[[ "$(docker image inspect --format '{{.Id}}' "$TARGET_FULL_IMAGE")" == "$TARGET_ID" ]] || { log_err "Target tag moved after preflight."; exit 1; }
compose_cmd up -d --no-deps --no-build --pull never --force-recreate "$SERVICE_NAME"
wait_gateway_healthy "$TARGET_ID" "$TARGET_FULL_IMAGE"
trap - EXIT INT TERM
resume_if_drained || exit 2
log_info "Gateway upgrade to $TARGET_FULL_IMAGE verified."
