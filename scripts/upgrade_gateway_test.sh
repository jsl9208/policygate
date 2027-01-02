#!/usr/bin/env bash
# Offline behavior tests. Symlinks to this script replace both external CLIs.
# Run from any directory. Requires bash and jq. Uses real 30s and 6s deadlines.
set -euo pipefail
umask 077

event() { printf '%s\n' "$1" >> events; }

mock_compose() {
  local env="" files="" override="" ref="" key=GATEWAY_IMAGE id
  while (( $# )); do
    case "$1" in
      -p) [[ "$2" == demo ]]; shift 2 ;;
      -f)
        [[ -f "$2" ]]
        if [[ "$2" == */image.yml ]]; then
          override="$2"
        else
          files="${files}${files:+,}${2##*/}"
        fi
        shift 2 ;;
      --env-file) env="$2"; [[ -f "$env" && "${env##*/}" == "$ENV_NAME" ]]; shift 2 ;;
      *) break ;;
    esac
  done
  [[ "$files" == "$FILES" && "${!#}" == "$SERVICE" ]]
  [[ ! -e "$ENV_NAME" || -n "$env" ]]
  if [[ "$1" == ps ]]; then
    if [[ "$FAULT" == exited && "$*" != *--all* && "$(<live)" == *sha256:new ]]; then return 0; fi
    echo cid
    return 0
  fi
  if [[ -n "$override" ]]; then
    grep -Fq "  \"$SERVICE\":" "$override"
    ref="$(awk -F '"' '/image:/ {print $2}' "$override")"
  else
    if [[ "$MODE" == aio ]]; then key=AIO_IMAGE; fi
    ref="${!key:-}"
    if [[ -z "$ref" && -n "$env" ]]; then
      ref="$(awk -F= -v k="$key" '$1==k {print $2}' "$env")"
    fi
    ref="${ref:-$OLD}"
  fi
  case "$1" in
    config) [[ "$2" == --images ]]; echo "$ref" ;;
    up)
      [[ "$*" == "up -d --no-deps --no-build --pull never --force-recreate $SERVICE" ]]
      id=new
      if [[ "$ref" == "$OLD" && ! -e tag-moved ]]; then id=old; fi
      event "up-$id"
      printf '%s sha256:%s\n' "$ref" "$id" > live
      ;;
    *) exit 91 ;;
  esac
}

mock_docker() {
  local ref id state=running restarts=0 health=healthy
  printf 'docker %s\n' "$*" >> argv
  read -r ref id < live
  case "$1" in
    compose) shift; mock_compose "$@" ;;
    inspect)
      [[ "$2" == --format && "$4" == cid ]]
      case "$3" in
        '{{.RestartCount}}') echo "${HISTORY:-0}" ;;
        '{{.Image}}') echo "$id" ;;
        '{{.Config.Image}}') echo "$ref" ;;
        *project.config_files*) cat deployed ;;
        *compose.project*) echo demo ;;
        *.Mounts*) echo test-volume ;;
        *'.State.Status'*'.RestartCount'*'.State.Health.Status'*)
          if [[ "$id" == sha256:old && ! -e pin ]]; then restarts="${HISTORY:-0}"; fi
          if [[ "$id" == sha256:new ]]; then
            echo sample >> samples
            case "$FAULT" in
              restarting|exited|dead) state="$FAULT" ;;
              crash|both-dead) restarts=2 ;;
              once) restarts=1 ;;
              wrong-id) id=sha256:other ;;
              wrong-ref) ref=other:unexpected ;;
              unhealthy|none) health="$FAULT" ;;
            esac
          elif [[ "$FAULT" == both-dead ]]; then
            state=dead
          fi
          echo "$id $ref $state $restarts $health" ;;
        *) exit 92 ;;
      esac ;;
    image)
      case "$2" in
        inspect)
          if [[ "$5" == policygate-rollback:old ]]; then
            cat pin
          elif [[ "$5" == "$OLD" && ! -e tag-moved ]]; then
            echo sha256:old
          else
            echo sha256:new
          fi ;;
        tag)
          [[ "$3" == sha256:old ]]
          if [[ "$4" == policygate-rollback:old ]]; then
            echo "$3" > pin
          else
            [[ "$4" == "$OLD" && "$(<pin)" == "$3" ]]
            rm tag-moved
          fi ;;
        *) exit 93 ;;
      esac ;;
    volume) [[ "$*" == "volume inspect test-volume" ]] ;;
    pull) if [[ "$2" == "$OLD" ]]; then : > tag-moved; fi ;;
    run)
      [[ "$*" == *"--network none --cap-drop ALL"* && "$*" == *"test-volume:/var/lib/policygate-gateway:ro sha256:new check -c "* ]]
      [[ "$FAULT" != preflight ]] ;;
    exec)
      [[ "$2" == cid ]]
      if [[ "$*" == "exec cid policygate ha-status --json" ]]; then
        if [[ "$MODE" == aio && "$FAULT" != uds ]]; then exit 1; fi
        case "$LOCAL_STATE" in
          empty) return 0 ;;
          error) echo 'control socket failed' >&2; exit 1 ;;
          missing-id) echo '{"state":"active"}' ;;
          reversed) echo '{"node_id":"gw-self","state":"active"}' ;;
          legacy) echo 'flag provided but not defined: -json' >&2; exit 2 ;;
          *) printf '{"state":"%s","node_id":"gw-self"}\n' "$LOCAL_STATE" ;;
        esac
      elif [[ "$3" == sh ]]; then
        [[ "$MODE" == aio && "$4" == -c && "$5" == '[ -e "$1" ] && echo present || echo absent' &&
           "$6" == _ && "$7" == /var/lib/policygate-gateway/ha-config.json ]]
        if [[ "$FAULT" == exec-error ]]; then exit 1; fi
        if [[ "$LOCAL_STATE" == disabled ]]; then echo absent; else echo present; fi
      else
        if [[ "$MODE" == aio ]]; then
          [[ "$*" == "exec cid /usr/local/bin/policygate healthcheck" ]]
        else
          [[ "$*" == "exec cid /usr/local/bin/gateway-ctl -healthcheck" ]]
        fi
        if [[ "$id" == sha256:new && "$FAULT" == escape ]]; then
          echo 'readyz HTTP 503' >&2
          exit 1
        fi
        event "green-${id#sha256:}"
      fi ;;
    *) exit 94 ;;
  esac
}

mock_curl() {
  local header method="" body="" action token code=200 response='{"ok":true}'
  local peer=standby owner=gw-self self=active bound=false online=true healthy=true witness=true enabled=true
  printf 'curl %s\n' "$*" >> argv
  ps -p "$$" -o command= >> argv
  [[ "$1" == -q && " $* " == *" -K - "* && -z "${PANEL_TOKEN+x}" ]]
  token="$(<expected-token)"
  IFS= read -r header
  [[ "$header" == "header = \"Authorization: Bearer $token\"" ]]
  while (( $# > 1 )); do
    case "$1" in
      -X) method="$2"; shift 2 ;;
      --data) body="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  action="${1##*/}"
  [[ "$1" == "$EXPECTED_URL/api/ha/$action" ]]
  event "$action"
  case "$action" in
    status)
      [[ "$method" == GET && -z "$body" ]]
      case "$FAULT" in
        malformed) printf '{}\n200'; return 0 ;;
        standby) self=standby; owner=gw-peer; peer=active ;;
        unreachable) echo "$token" >&2; exit 7 ;;
        offline) online=false ;;
        sick) healthy=false ;;
        witness) witness=false ;;
        disabled) enabled=false ;;
      esac
      if [[ -e drained ]]; then
        if [[ "$FAULT" == transient && ! -e waited ]]; then : > waited; exit 7; fi
        self=maintenance_drain
        owner=gw-peer
        peer=active
        bound=true
        if [[ "$FAULT" == partial ]]; then bound=false; fi
        if [[ "$FAULT" == delay && ! -f waited ]]; then bound=false; : > waited; fi
      fi
      response="$(printf '{"config":{"enabled":%s,"vip_bindings":[{},{}]},"active_gateway_id":"%s","gateways":[
        {"gateway_id":"gw-self","online":true,"state":"%s"},
        {"gateway_id":"gw-peer","online":%s,"state":"%s","local_healthy":%s,"witness_ok":%s,"vip_bindings":[{"bound":true},{"bound":%s}]}]}' \
        "$enabled" "$owner" "$self" "$online" "$peer" "$healthy" "$witness" "$bound")" ;;
    drain|resume)
      if [[ "$MODE" == aio && "$FAULT" != uds ]]; then
        [[ "$body" == '{"gateway_id":"gw-primary"}' ]]
      else
        [[ "$body" == '{"gateway_id":"gw-self"}' ]]
      fi
      [[ "$method" == POST ]]
      if [[ "$FAULT" == "$action-409" ]]; then
        code=409
        response="{\"ok\":false,\"error\":\"$token\"}"
      elif [[ "$FAULT" == drain-unconfirmed && "$action" == drain ]]; then
        response='{"ok":false}'
      elif [[ "$action" == drain ]]; then
        : > drained
      else
        rm drained
      fi ;;
    *) exit 95 ;;
  esac
  if [[ "$MODE" == aio && "$FAULT" != uds ]]; then response="${response//gw-self/gw-primary}"; fi
  printf '%s\n%s' "$response" "$code"
}

case "${0##*/}" in
  docker) mock_docker "$@"; exit ;;
  curl) mock_curl "$@"; exit ;;
esac

command -v jq >/dev/null || { echo 'Tests require jq.' >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd -P)"
script="$here/upgrade-gateway.sh"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
mkdir "$root/bin"
for cli in docker curl; do ln -s "$here/${0##*/}" "$root/bin/$cli"; done
export PATH="$root/bin:$PATH"
unset COMPOSE_FILE ENV_FILE GATEWAY_IMAGE GATEWAY_IMAGE_TAG AIO_IMAGE GATEWAY_STATE_VOLUME GATEWAY_PREFLIGHT_NETWORK
export MODE ENV_NAME FILES SERVICE OLD LOCAL_STATE FAULT XDG_STATE_HOME EXPECTED_URL
count=0

fixture() {
  count=$((count + 1))
  mkdir "$root/$count"
  cd -P "$root/$count"
  MODE="$1"
  LOCAL_STATE="${2:-disabled}"
  FAULT="${3:-ok}"
  ENV_NAME=".env.$MODE"
  FILES="docker-compose.$MODE.yml"
  SERVICE=gateway
  OLD=ghcr.io/jsl9208/policygate-gateway:old
  if [[ "$MODE" == aio ]]; then SERVICE=policygate; OLD=ghcr.io/jsl9208/policygate:old; fi
  XDG_STATE_HOME="$PWD/state"
  EXPECTED_URL=http://127.0.0.1:8080
  echo services: > "$FILES"
  echo "$PWD/$FILES" > deployed
  echo "$OLD sha256:old" > live
  printf 'offline-%s-%s\n' "$RANDOM" "$RANDOM" > expected-token
  printf 'GATEWAY_NETWORK_MODE=none\nADMIN_TOKEN="%s" # keep\n' "$(<expected-token)" > "$ENV_NAME"
  cp "$ENV_NAME" original
  : > argv
  : > events
  : > samples
}

fail() { echo "FAIL $count ($MODE $LOCAL_STATE $FAULT) $*" >&2; exit 1; }
pass() { printf 'ok %02d  %s\n' "$count" "$*"; }
contains() { grep -Fq -- "$2" "$1" || fail "missing $2 in $1"; }
sequence() {
  local got
  got="$(paste -sd ',' events)"
  [[ "$got" == "$1" ]] || fail "expected $1, got $got"
}

run() {
  local expected="$1" rc=0
  shift
  bash -x "$script" "$@" > output 2>&1 || rc=$?
  if grep -Fq -f expected-token output argv; then fail 'token in process arguments or logs'; fi
  if (( rc != expected )); then
    cat output >&2
    fail "expected exit $expected, got $rc"
  fi
}

unchanged() {
  cmp -s original "$ENV_NAME" && [[ ! -e .gateway-upgrade.prev && ! -e pin && "$(<live)" == "$OLD sha256:old" ]] ||
    fail 'blocked deployment changed'
}

restored() {
  cmp -s original "$ENV_NAME" && [[ "$(<live)" == "$OLD sha256:old" ]] || fail 'rollback did not restore original inputs and ID'
  contains output "Restored $OLD (sha256:old)"
}

for mode in stack gateway aio; do
  fixture "$mode"
  if [[ "$mode" == stack ]]; then run 0 new; else run 0 --compose "$FILES" new; fi
  contains argv "--env-file $ENV_NAME ps -q $SERVICE"
  contains argv "pull ${OLD%:*}:new"
  contains argv 'image tag sha256:old policygate-rollback:old'
  if [[ "$MODE" == aio ]]; then
    contains "$ENV_NAME" "AIO_IMAGE=${OLD%:*}:new"
    if grep -q '^GATEWAY_IMAGE' "$ENV_NAME"; then fail 'AIO wrote gateway image'; fi
  else
    contains "$ENV_NAME" "GATEWAY_IMAGE=${OLD%:*}:new"
    contains "$ENV_NAME" "GATEWAY_IMAGE_TAG=new"
  fi
  [[ "$(<"$(<.gateway-upgrade.prev)/service")" == "$SERVICE" ]] || fail 'incorrect saved service'
  sequence up-new,green-new
  pass "$mode defaults, image, snapshot and live health probe"
done

for mode in stack aio gateway; do
  fixture "$mode"
  rm "$ENV_NAME"
  run 1 -f "$FILES" new
  contains output "$ENV_NAME"
  [[ ! -s argv && ! -e .gateway-upgrade.prev ]] || fail 'missing env reached Docker'
  pass "$mode missing env blocked before Docker"
done

fixture stack
rm "$ENV_NAME"
run 0 --allow-no-env-file new
run 0 --rollback
[[ ! -f "$ENV_NAME" ]] || fail 'rollback left a synthetic env'
sequence up-new,green-new,up-old,green-old
pass 'explicit no-env opt-in and rollback to absent env'

fixture aio active
run 0 --compose-file "$FILES" --dry-run --skip-pull new
unchanged
sequence ''
contains output 'Dry-run complete'
pass 'dry-run runs read-only preflight without HA or snapshot'

fixture stack active preflight
run 1 new
unchanged
sequence ''
contains output 'Preflight sing-box check FAILED'
pass 'preflight rejects invalid target before HA'

fixture aio
SERVICE=custom-aio
mv "$ENV_NAME" .env.custom
ENV_NAME=.env.custom
echo 'AIO_IMAGE=registry.example:5000/demo:stale' >> "$ENV_NAME"
cp "$ENV_NAME" original
echo override > extra.yml
echo "$PWD/$FILES,$PWD/extra.yml" > deployed
base="$FILES"
FILES="$FILES,extra.yml"
run 0 --compose "$base" --override-file extra.yml --env-file "$ENV_NAME" --service "$SERVICE" --target-tag new
contains "$ENV_NAME" 'AIO_IMAGE=registry.example:5000/demo:new'
echo changed > "$base"
echo changed > extra.yml
rm "$ENV_NAME"
run 0 --rollback
restored
[[ "$(<"$base")" == services: && "$(<extra.yml)" == override ]] || fail 'ordered Compose inputs not restored'
contains "$(<.gateway-upgrade.prev)/image.yml" '"custom-aio":'
run 0 --rollback
contains output 'already healthy'
sequence up-new,green-new,up-old,green-old,green-old
pass 'custom AIO service, registry port, ordered overrides and idempotent one-line rollback'

fixture stack
run 2 --rollback
contains output 'Rollback state file missing'
echo invalid > .gateway-upgrade.prev
run 2 --rollback
contains output 'Invalid rollback state'
[[ ! -s argv ]] || fail 'invalid pointer reached Docker'
pass 'missing or corrupt rollback state refused'

fixture gateway
run 0 -f "$FILES" new
rm "$(<.gateway-upgrade.prev)/env"
run 2 --rollback
contains output 'incomplete rollback snapshot'
contains "$ENV_NAME" 'GATEWAY_IMAGE_TAG=new'
sequence up-new,green-new
pass 'incomplete snapshot cannot erase env'

for fault in restarting exited dead crash wrong-id wrong-ref; do
  fixture stack disabled "$fault"
  start=$SECONDS
  run 1 new
  elapsed=$((SECONDS - start))
  restored
  sequence up-new,up-old,green-old
  (( elapsed < 10 )) || fail 'slow crash rollback'
  expected=1
  if [[ "$fault" == restarting ]]; then expected=2; fi
  [[ "$(grep -c sample samples)" == "$expected" ]] || fail 'incorrect sample count'
  pass "$fault fast rollback ($expected samples, ${elapsed}s)"
done

fixture stack disabled crash
run 1 old
restored
contains argv "image tag sha256:old $OLD"
sequence up-new,up-old,green-old
pass 'same-tag rollback restores pinned image ID'

for fault in unhealthy once; do
  fixture gateway standby "$fault"
  run 1 --compose "$FILES" --health-timeout 2 new
  restored
  sequence up-new,up-old,green-old
  contains output 'readiness timed out after 2s'
  pass "$fault cannot pass readiness"
done

for local_state in empty legacy standby shadow_standby maintenance_drain; do
  fixture stack "$local_state" none
  run 0 new
  sequence up-new,green-new
  pass "$local_state skips panel, live probe required without Docker healthcheck"
done

fixture stack error
run 1 new
unchanged
sequence ''
contains output 'Cannot query local HA status'
pass 'local control error refuses an unverified handoff'

fixture stack missing-id
run 1 new
unchanged
sequence ''
contains output 'missing active node_id'
pass 'active status without local node ID fails closed'

fixture stack active
run 1 --panel-token-file absent new
unchanged
sequence ''
contains output 'Cannot read --panel-token-file'
pass 'missing explicit token file cannot fall back to env'

fixture stack active
printf 'line-one\nline-two\n' > invalid-token
run 1 --panel-token-file invalid-token new
unchanged
sequence ''
contains output 'invalid panel admin token'
pass 'multiline token rejected before curl'

fixture stack active delay
printf 'PANEL_BIND_IP=0.0.0.0\nPANEL_PORT=8081\nPOLICYGATE_PORT=8181\n' >> "$ENV_NAME"
EXPECTED_URL=http://127.0.0.1:8181
run 0 new
sequence status,drain,status,status,up-new,green-new,resume
[[ ! -e drained ]] || fail 'node still drained'
pass 'active stack waits for all VIPs, then upgrades, verifies and resumes'

fixture aio
echo ADMIN_TOKEN= > "$ENV_NAME"
run 0 -f "$FILES" new
sequence up-new,green-new
contains argv /ha-config.json
pass 'AIO without socket, HA config or token upgrades without panel'

for fault in transient uds; do
  fixture aio active "$fault"
  run 0 -f "$FILES" new
  if [[ "$fault" == transient ]]; then
    sequence status,drain,status,status,up-new,green-new,resume
  else
    sequence status,drain,status,up-new,green-new,resume
    if grep -q ha-config.json argv; then fail 'socket success triggered fallback'; fi
  fi
  pass "active AIO $fault completes verified handoff"
done

for fault in exec-error no-token unreachable malformed; do
  fixture aio active "$fault"
  if [[ "$fault" == no-token ]]; then echo ADMIN_TOKEN= > "$ENV_NAME"; cp "$ENV_NAME" original; fi
  run 1 -f "$FILES" new
  unchanged
  case "$fault" in
    exec-error|no-token) sequence '' ;;
    *) sequence status ;;
  esac
  pass "AIO $fault blocks unverified upgrade"
done

for fault in disabled standby; do
  fixture aio active "$fault"
  run 0 -f "$FILES" new
  sequence status,up-new,green-new
  pass "AIO panel reports $fault and skips drain"
done

fixture aio active crash
printf 'PANEL_BIND_IP=192.0.2.9\nPANEL_PORT=8182\nADMIN_TOKEN=\nADMIN_AUTH_TOKEN=%s\n' "$(<expected-token)" >> "$ENV_NAME"
cp "$ENV_NAME" original
EXPECTED_URL=http://192.0.2.9:8182
run 1 -f "$FILES" new
restored
sequence status,drain,status,up-new,up-old,green-old,resume
pass 'active AIO uses legacy port and token, resumes only after rollback is healthy'

fixture stack active both-dead
run 2 new
sequence status,drain,status,up-new,up-old
contains output 'CRITICAL: rollback failed'
[[ -e drained ]] || fail 'unhealthy original was resumed'
pass 'failed rollback health check keeps node drained and reports critical failure'

fixture gateway active
run 1 -f "$FILES" new
unchanged
sequence ''
contains output 'requires --panel-url'
pass 'active standalone requires explicit panel URL'

fixture gateway reversed
EXPECTED_URL=https://panel.example
echo 'ADMIN_TOKEN=ignored' >> "$ENV_NAME"
run 0 -f "$FILES" --panel-url "$EXPECTED_URL/" --panel-token-file expected-token new
sequence status,drain,status,up-new,green-new,resume
pass 'explicit panel and token file win, bearer only on curl stdin, no token in ps, argv or bash -x logs'

for fault in sick offline witness disabled unreachable drain-409 drain-unconfirmed; do
  fixture stack active "$fault"
  run 1 new
  unchanged
  case "$fault" in
    drain-409) sequence status,drain; contains output 'HTTP 409' ;;
    drain-unconfirmed) sequence status,drain; contains output 'did not confirm drain' ;;
    unreachable) sequence status; contains output 'request failed' ;;
    *) sequence status; contains output 'no healthy online standby' ;;
  esac
  pass "HA $fault blocks upgrade without recreation"
done

fixture gateway active sick
run 0 -f "$FILES" --skip-ha-drain new
sequence up-new,green-new
pass 'explicit --skip-ha-drain bypasses HA'

fixture stack active resume-409
run 2 new
sequence status,drain,status,up-new,green-new,resume
contains output 'HA resume failed'
pass 'resume failure reported without undoing healthy upgrade'

fixture stack active partial
start=$SECONDS
HISTORY=2 run 1 new
elapsed=$((SECONDS - start))
unchanged
contains output 'within 6s'
[[ "$(tail -n 2 events | paste -sd ',' -)" == green-old,resume && ! -e drained ]] || fail 'incomplete handoff did not resume original'
(( elapsed >= 5 && elapsed < 12 )) || fail 'takeover deadline'
pass "partial VIP takeover stops in ${elapsed}s and resumes healthy original without recreation"

for fault in state-move env-interrupt restore-move; do
  fixture stack disabled "$fault"
  mkdir bin
  cat > bin/mv <<'MOCK'
#!/usr/bin/env bash
case "$FAULT:$1" in
  state-move:.gateway-upgrade.prev.*|restore-move:*/.env.stack.*) exit 1 ;;
  env-interrupt:*/.env.upgrade.*) kill -TERM "$PPID"; exit 1 ;;
esac
exec /bin/mv "$@"
MOCK
  chmod +x bin/mv
  if [[ "$fault" == restore-move ]]; then
    run 0 new
    PATH="$PWD/bin:$PATH" run 2 --rollback
  else
    PATH="$PWD/bin:$PATH" run 1 new
  fi
  if compgen -G '.env.upgrade.*' || compgen -G '.gateway-upgrade.prev.*' || compgen -G '.env.stack.*'; then
    fail 'temporary file leaked'
  fi
  pass "$fault cleans up temporary files"
done

fixture stack disabled escape
start=$SECONDS
run 1 new
elapsed=$((SECONDS - start))
restored
sequence up-new,up-old,green-old
contains output 'readyz HTTP 503'
contains output 'readiness timed out after 30s'
(( elapsed >= 29 && elapsed < 40 )) || fail 'default deadline'
pass "escape-hatch probe exit 1 overrides cached healthy, real 30s timeout and rollback (${elapsed}s)"
echo "PASS $count offline upgrade tests"
