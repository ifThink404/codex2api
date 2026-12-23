# shared helpers for blue-green
APP_DIR=${CODEX_BG_APP_DIR:-/opt/codex2api-session-window}
BG=$APP_DIR/bg
NET=codex2api-local_codex2api-net
PROXY=c2s-proxy
STATE=$BG/active   # contains blue|green
PUBLIC_IP=$(cat $BG/public_ip 2>/dev/null || echo 127.0.0.1); PUBLIC_PORT=$(cat $BG/public_port 2>/dev/null || echo 8080)
log(){ echo "[$(date '+%F %T')] $*"; }
other(){ [ "$1" = blue ] && echo green || echo blue; }
active(){ cat $STATE 2>/dev/null || echo none; }
wait_health(){ # $1 container ; returns 0 when /health ok via proxy network
  for i in $(seq 1 90); do
    if docker exec $PROXY wget -q -T3 -O- "http://$1:8080/health" 2>/dev/null | grep -q '"status":"ok"'; then return 0; fi
    [ "$(docker inspect -f '{{.State.Running}}' $1 2>/dev/null)" = true ] || { log "$1 not running"; return 1; }
    sleep 2
  done; return 1; }
health_build(){
  # /health is compact JSON. Only compare the non-sensitive build SHA, and
  # allow historical binaries that did not include it.
  sed -nE 's/.*"build_sha"[[:space:]]*:[[:space:]]*"([[:alnum:]._-]+)".*/\1/p'
}
# This is a cutover gate, not a liveness dependency. The old instance must
# stay routable even if a fresh settings read is temporarily impossible.
verify_target_settings(){
  local target="codex2api-$new" direct body started
  source_unchanged && target_unchanged || return 1
  direct=$(docker exec "$PROXY" wget -q -T3 -O- "http://$target:8080/health" 2>/dev/null) || return 1
  printf '%s' "$direct" | grep -q '"status":"ok"' || return 1
  if [ "$operation" = deploy ]; then
    [ "$(printf '%s' "$direct" | health_build)" = "${requested:0:12}" ] || { log "candidate build mismatch"; return 1; }
  fi
  if printf '%s' "$direct" | grep -q '"settings_probe":"v1"'; then
    body=$(docker exec "$target" wget -q -T4 -O- http://127.0.0.1:8080/readyz 2>/dev/null) || { log "candidate settings check failed"; return 1; }
    [ "$body" = ready ] || { log "candidate did not confirm settings"; return 1; }
  elif [ "$operation" = rollback ] && ! printf '%s' "$direct" | grep -q '"settings_probe"'; then
    # Legacy rollback only. Ignore logs from previous boots, require a
    # positive persisted-settings message and never print old proxy URLs.
    started=$(docker inspect -f '{{.State.StartedAt}}' "$target") || return 1
    [ -n "$started" ] || return 1
    docker logs --since "$started" "$target" 2>&1 | awk '
      /已加载持久化业务设置:/ { loaded=1 }
      /读取系统设置失败|初次运行，初始化系统默认设置/ { failed=1 }
      END { exit !(loaded && !failed) }' || { log "legacy rollback settings unverified"; return 1; }
  else
    log "candidate lacks a supported settings probe"
    return 1
  fi
  source_unchanged && target_unchanged
}
switch_to(){ # $1 color
  local direct public expected observed
  printf 'upstream c2s_app { server codex2api-%s:8080 max_fails=0; keepalive 64; }\n' "$1" > "$BG/upstream.conf" || return 1
  docker exec "$PROXY" nginx -t -q && docker exec "$PROXY" nginx -s reload || return 1
  sleep 2
  direct=$(docker exec "$PROXY" wget -q -T3 -O- "http://codex2api-$1:8080/health") || return 1
  public=$(curl -sf -m5 "http://$PUBLIC_IP:$PUBLIC_PORT/health") || return 1
  printf '%s' "$direct" | grep -q '"status":"ok"' || return 1
  printf '%s' "$public" | grep -q '"status":"ok"' || return 1
  expected=$(printf '%s' "$direct" | health_build); observed=$(printf '%s' "$public" | health_build)
  [ -z "$expected" ] || [ "$expected" = "$observed" ]
}
run_color(){ # Recreate only a stopped target. A journaled running target is resumed separately.
  local name="codex2api-$1" running require_existing=1
  if [ "$old" = none ]; then require_existing=0; fi
  if docker container inspect "$name" >/dev/null 2>&1; then
    running=$(docker inspect -f '{{.State.Running}}' "$name") || return 1
    [ "$running" = false ] || { log "refusing to replace live $name"; return 1; }
    docker rm "$name" >/dev/null || return 1
  fi
  docker run -d --name "$name" --network "$NET" --env-file "$APP_DIR/.env" \
    -e CODEX_ANTIDISTILL_CONTROL_DIR=/run/codex2api-handoff \
    -e CODEX_REQUIRE_EXISTING_SETTINGS="$require_existing" \
    -v codex2api-local_image-assets:/data -v "$APP_DIR/logs:/app/logs" \
    --restart unless-stopped --stop-timeout 60 --label "c2s.color=$1" "$2" >/dev/null
}
# ---- human-readable version labels: <YYYYMMDD local>-V<n>, per host ----
VHIST=$BG/version_history   # lines: version sha12 sha40 utc_time local_time color image_id
next_version(){ local d=$(date +%Y%m%d) n
  n=$(awk -v d="$d" '$1 ~ "^"d"-V" {sub(/.*-V/,"",$1); if($1+0>m)m=$1+0} END{print m+0}' $VHIST 2>/dev/null)
  echo "$d-V$((n+1))"; }
record_version(){ # $1 version $2 sha40 $3 color $4 image
  docker tag "$4" codex2api-sw:$1 || return 1
  echo "$1 ${2:0:12} $2 $(date -u +%FT%TZ) $(date +%FT%T%z) $3 $(docker inspect -f '{{.Id}}' "$4" | cut -c8-19)" >> $VHIST; }
live_version(){ local id; id=$(docker inspect -f '{{.Image}}' codex2api-$(active) 2>/dev/null | cut -c8-19)
  awk -v id="$id" '$7==id{v=$1} END{print (v?v:"unlabeled")}' $VHIST 2>/dev/null; }
cleanup_images(){ # keep 3 newest image IDs + any used by blue/green containers
  local keep used; used=$(docker inspect -f '{{.Image}}' codex2api-blue codex2api-green 2>/dev/null | cut -c8-19)
  keep=$(docker images codex2api-sw --format '{{.CreatedAt}}\t{{.ID}}' | sort -r | awk '!s[$NF]++{print $NF}' | head -3)
  for id in $(docker images codex2api-sw --format '{{.ID}}' | sort -u); do
    echo "$keep $used" | grep -q "$id" || docker images codex2api-sw --format '{{.ID}} {{.Repository}}:{{.Tag}}' | awk -v i=$id '$1==i{print $2}' | xargs -r docker rmi >/dev/null 2>&1
  done; }

. "$(dirname "${BASH_SOURCE[0]}")/handoff.sh"
