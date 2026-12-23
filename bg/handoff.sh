# Sourced by lib.sh. Both callers hold the same host-wide deployment lock.
# The journal contains only deployment metadata. It never contains status JSON,
# credentials, or source ranking rows.
CONTROL_DIR=/run/codex2api-handoff
CONTROL_BIN=/usr/local/bin/codex2api
PENDING=$BG/handoff.pending

persist_transition(){
  local next=$1 tmp
  tmp=$(mktemp "$BG/.handoff.XXXXXX") || return 1
  printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$operation" "$requested" "$old" "$new" "$old_role" "$protocol" "$version" "$old_boot" "$new_boot" "$next" "$new_role" > "$tmp" &&
    mv -f "$tmp" "$PENDING" || return 1
  step=$next
}

load_transition(){
  IFS='|' read -r operation requested old new old_role protocol version old_boot new_boot step new_role < "$PENDING" || return 1
  # Earlier journals allowed only identical modes in a planned handoff.
  if [ -z "$new_role" ]; then
    if [ "$protocol" = planned ]; then new_role=$old_role; else new_role=unknown; fi
  fi
  [[ "$operation" == deploy || "$operation" == rollback ]] &&
    [[ "$old" == blue || "$old" == green || "$old" == none ]] &&
    [[ "$new" == blue || "$new" == green ]] && [[ "$new" != "$old" ]] &&
    [[ "$requested" =~ ^[a-zA-Z0-9._-]+$ && "$version" =~ ^[a-zA-Z0-9._-]+$ ]] &&
    [[ "$old_boot" =~ ^[[:alnum:]_.:/+-]+$ && "$new_boot" =~ ^[[:alnum:]_.:/+-]+$ ]] &&
    [[ "$new_role" =~ ^(unknown|legacy|off|shadow|enforce)$ ]] &&
    [[ "$old_role" =~ ^(legacy|off|shadow|enforce|none)$ && "$protocol" =~ ^(unknown|planned|compat)$ ]] &&
    [[ "$step" =~ ^(begin|start|check|switching|switched|retiring|promoting|canceling|reverting|finished)$ ]]
}

control(){
  docker exec "codex2api-$1" "$CONTROL_BIN" --anti-distill-control "$2" >/dev/null 2>&1
}

# Prints two validated words, never arbitrary text from the service.
control_state(){
  local color=$1 fields=${2:-state} socket json
  socket=$(docker exec "codex2api-$color" sh -c '
    if test -S "$1"; then printf present; else printf absent; fi
  ' sh "$CONTROL_DIR/control.sock" 2>/dev/null) || return 1
  case "$socket" in absent) echo "legacy legacy"; return 0;; present) ;; *) return 1;; esac
  json=$(docker exec "codex2api-$color" "$CONTROL_BIN" --anti-distill-control status 2>/dev/null) || return 1
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$json" | python3 -c '
import json,sys
try:
    obj=json.load(sys.stdin)
    mode,phase=obj["mode"],obj["phase"]
    if mode not in ("off","shadow","enforce") or phase not in ("off","idle","active","prepared","handoff","sealed","fenced"): raise ValueError()
    if sys.argv[1]=="pair":
        token=obj["writer_token"]; prepared=obj["prepared_seq"]
        if type(token) is not int or token<=0 or type(prepared) is not int or prepared<0: raise ValueError()
        print(mode,phase,token,prepared)
    else: print(mode,phase)
except (ValueError,KeyError,TypeError):
    sys.exit(1)' "$fields"
  elif command -v jq >/dev/null 2>&1; then
    printf '%s' "$json" | jq -er --arg fields "$fields" 'select(.mode == "off" or .mode == "shadow" or .mode == "enforce") | select(.phase == "off" or .phase == "idle" or .phase == "active" or .phase == "prepared" or .phase == "handoff" or .phase == "sealed" or .phase == "fenced") | if $fields == "pair" then
      select((.writer_token|type) == "number" and .writer_token > 0 and (.prepared_seq|type) == "number" and .prepared_seq >= 0)
      | [.mode,.phase,(.writer_token|tostring),(.prepared_seq|tostring)]|join(" ")
    else .mode+" "+.phase end'
  else
    log "install python3 or jq to read local handoff status" >&2
    return 1
  fi
}

handoff_namespace(){
  local value
  value=$(docker exec "codex2api-$1" sh -c 'printf "%s" "${CODEX_ANTIDISTILL_NAMESPACE:-default}"' 2>/dev/null) || return 1
  value=$(printf '%s' "$value" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  value=${value:-default}
  [[ "$value" =~ ^[a-zA-Z0-9._:-]{1,128}$ ]] || return 1
  printf '%s' "$value"
}

ready_pair(){
  local source receiver source_mode source_phase source_token source_seq target_mode target_phase target_token target_seq src_ns dst_ns
  source_unchanged && target_unchanged || return 1
  src_ns=$(handoff_namespace "$old") && dst_ns=$(handoff_namespace "$new") || return 1
  [ "$src_ns" = "$dst_ns" ] || { log "source and receiver namespaces differ; keeping the source"; return 1; }
  source=$(control_state "$old" pair) && receiver=$(control_state "$new" pair) || return 1
  read -r source_mode source_phase source_token source_seq <<< "$source"
  read -r target_mode target_phase target_token target_seq <<< "$receiver"
  # The active lease and receiver reservation belong to one transition. The
  # recovery policy selected locally on the receiver is independent of that lease.
  [[ "$source_mode" = "$old_role" && "$source_phase" = handoff &&
     "$target_mode" = "$new_role" && "$target_phase" = prepared &&
     "$source_token" =~ ^[1-9][0-9]*$ && "$source_token" = "$target_token" &&
     "$target_seq" =~ ^[1-9][0-9]*$ ]] && source_unchanged && target_unchanged
}

running(){
  local result
  result=$(docker inspect -f '{{.State.Running}}' "codex2api-$1" 2>/dev/null) || return 2
  case "$result" in true) return 0;; false) return 1;; *) return 2;; esac
}

boot_id(){
  docker inspect -f '{{.Id}}/{{.State.StartedAt}}' "codex2api-$1" 2>/dev/null
}

source_unchanged(){
  [ "$old" = none ] || [ "$(boot_id "$old")" = "$old_boot" ]
}

target_unchanged(){
  [ "$new_boot" = pending ] || [ "$(boot_id "$new")" = "$new_boot" ]
}

routing_color(){
  # A crash between reload and publishing the active marker is handled by
  # the pending journal. Never start an unrelated transition across a mismatch.
  sed -nE 's/.*server codex2api-(blue|green):[0-9]+.*/\1/p' "$BG/upstream.conf" 2>/dev/null
}

init_transition(){
  local op=$1 target=$2 label=$3 state mode phase routed
  if [ -e "$PENDING" ]; then
    load_transition || { log "invalid handoff journal; source and target left running"; return 1; }
    if [[ "$operation" != "$op" || "$requested" != "$target" ]]; then
      log "finish pending $operation $requested (step $step) before another transition"; return 1
    fi
    log "resuming $operation $requested, $old -> $new at $step"
    return 0
  fi
  operation=$op; requested=$target; version=$label; protocol=unknown; new_role=unknown
  old=$(active) || return 1
  case "$old" in blue|green|none) ;; *) log "invalid active color"; return 1;; esac
  new=$(other "$old")
  routed=$(routing_color)
  if [[ "$old" != none && "$routed" != "$old" || "$old" == none && -n "$routed" ]]; then log "proxy and active marker disagree; refusing to replace any container"; return 1; fi
  if running "$new"; then log "uncharted live target codex2api-$new; keeping both containers"; return 1; fi
  old_role=none; old_boot=none; new_boot=pending
  if [ "$old" != none ]; then
    running "$old" || { log "active source is not running"; return 1; }
    old_boot=$(boot_id "$old") || return 1
    [[ "$old_boot" =~ ^[[:alnum:]_.:/+-]+$ ]] || return 1
    state=$(control_state "$old") || { log "cannot read active source control"; return 1; }
    read -r mode phase <<< "$state"
    case "$mode/$phase" in legacy/legacy|off/off|shadow/active|enforce/active) old_role=$mode;;
      *) log "source already in $phase; refusing to adopt an unjournaled handoff"; return 1;;
    esac
  fi
  persist_transition begin
}

legacy_import(){
  local old_container="codex2api-$1" new_container="codex2api-$2" label captured_at markers marker outcome
  label=$(docker inspect -f '{{.Config.Image}}' "$old_container" 2>/dev/null) || label=unknown
  if [[ "$label" =~ ^codex2api-sw:([[:alnum:]_.-]{1,64})$ ]]; then label=${BASH_REMATCH[1]}; else label=unknown; fi
  # A legacy instance has no frozen export API. Mark the source boot BEFORE
  # sampling it. After a process crash, reading it again would yield a different
  # cutoff; do not present that newer response as a retry of the first snapshot.
  markers="$BG/legacy-rank-captures"
  marker="$markers/${old_boot//\//_}"
  (umask 077; mkdir -p "$markers") || { log "cannot save capture receipt; skipping optional legacy import"; return 0; }
  if [ -e "$marker" ]; then
    log "legacy capture already attempted for this source boot; retaining its separate history without re-reading live rankings"
    return 0
  fi
  captured_at=$(date -u '+%Y-%m-%dT%H:%M:%SZ') || return 0
  (umask 077; set -C; printf 'attempted %s\n' "$captured_at" > "$marker") 2>/dev/null ||
    { log "could not claim legacy capture receipt; skipping duplicate import"; return 0; }
  # The host does not read the secret or store the response. Feed only the bound
  # local endpoint. Disable tracing and suppress diagnostics carrying source data.
  if (set -o pipefail
      docker exec "$old_container" sh -c '
        set +x
        [ -n "${ADMIN_SECRET:-}" ] || exit 1
        exec wget -qO- -T 15 --header="X-Admin-Key: $ADMIN_SECRET" http://127.0.0.1:8080/api/admin/anti-distillation/stats
      ' 2>/dev/null |
      docker exec -i "$new_container" "$CONTROL_BIN" --anti-distill-control import-legacy "$label" "$captured_at" >/dev/null 2>&1); then
    outcome=imported
    log "stored previous-instance ranking as a separate historical snapshot"
  else
    outcome=unavailable
    log "previous ranking unavailable or unauthorized; you can import an authorized legacy snapshot manually. Continuing traffic cutover."
  fi
  printf '%s %s\n' "$outcome" "$captured_at" >> "$marker" || log "legacy capture outcome receipt unavailable"
}

begin_source(){
  local state
  case "$old_role" in shadow|enforce)
    state=$(control_state "$old") || return 1
    case "$state" in "$old_role active") control "$old" begin || return 1;;
      "$old_role handoff") ;; *) return 1;; esac
    state=$(control_state "$old") || return 1
    [ "$state" = "$old_role handoff" ] || return 1
  esac
  persist_transition start
}

start_target(){
  local target="codex2api-$new" image
  if running "$new"; then
    if [ "$operation" = deploy ]; then
      image=$(docker inspect -f '{{.Config.Image}}' "$target") || return 1
      [ "$image" = "codex2api-sw:${requested:0:12}" ] || { log "live target is not the journaled image"; return 1; }
    fi
  elif [ "$operation" = rollback ]; then
    docker start "$target" >/dev/null || return 1
  else
    run_color "$new" "codex2api-sw:${requested:0:12}" || return 1
  fi
  new_boot=$(boot_id "$new") || return 1
  [[ "$new_boot" =~ ^[[:alnum:]_.:/+-]+$ ]] || return 1
  persist_transition check
}

check_target(){
  local state mode phase
  wait_health "codex2api-$new" && verify_target_settings || return 1
  state=$(control_state "$new") || return 1
  read -r mode phase <<< "$state"
  if [[ "$old_role" =~ ^(shadow|enforce)$ && "$mode" =~ ^(shadow|enforce)$ ]]; then
    # An active receiver has not reserved this source. Validate the prepared
    # lease separately from the two independent recovery mode selections.
    [[ "$phase" == prepared ]] || { log "managed receiver mismatch ($mode/$phase), keeping source"; return 1; }
    new_role=$mode
    ready_pair || { log "source and receiver do not identify the same prepared handoff"; return 1; }
    protocol=planned
  else
    case "$mode/$phase" in legacy/legacy|off/off|shadow/active|enforce/active) ;; *) log "receiver not ready ($mode/$phase)"; return 1;; esac
    if [[ "$old_role" =~ ^(shadow|enforce)$ ]]; then
      control "$old" cancel || return 1
      state=$(control_state "$old") || return 1
      [ "$state" = "$old_role active" ] || return 1
    fi
    if [[ "$old_role" == legacy && "$mode" != legacy ]]; then legacy_import "$old" "$new"; fi
    new_role=$mode
    protocol=compat
    log "compatibility cutover ($old_role -> $mode); no managed checkpoint transfer"
  fi
  persist_transition switching
}

switch_target(){
  wait_health "codex2api-$new" || return 1
  # Rerun these checks even when the script resumes immediately before cutover.
  if [ "$protocol" = planned ]; then
    ready_pair && control "$new" prepare && ready_pair || return 1
  fi
  # Re-check after preparation, including a resumed switching journal.
  verify_target_settings || return 1
  switch_to "$new" || return 1
  persist_transition switched
}

mark_active(){
  local tmp
  tmp=$(mktemp "$BG/.active.XXXXXX") || return 1
  printf '%s\n' "$1" > "$tmp" && mv -f "$tmp" "$STATE"
}

abort_before_stop(){
  # Persist cancellation first so a killed script never resumes the failed cut.
  case "$step" in switching|switched|retiring) persist_transition reverting ;; *) persist_transition canceling ;; esac && finish_cancel
}

finish_cancel(){
  local state live image
  source_unchanged || { log "source identity changed during validation; retaining route and journal"; return 1; }
  if [ "$old" != none ]; then
    running "$old" && wait_health "codex2api-$old" || { log "source unavailable; retaining target and journal"; return 1; }
    if [[ "$old_role" =~ ^(shadow|enforce)$ ]]; then
      state=$(control_state "$old") || return 1
      case "$state" in "$old_role handoff"|"$old_role sealed") control "$old" cancel || return 1;;
        "$old_role active") ;; *) log "old writer unavailable ($state); retaining current route and journal"; return 1;; esac
      state=$(control_state "$old") || return 1
      [ "$state" = "$old_role active" ] || return 1
    fi
    if [ "$step" = reverting ]; then
      # An nginx reload may already have taken effect even if its health check failed.
      switch_to "$old" && mark_active "$old" || { log "could not verify old route; retaining target and journal"; return 1; }
    fi
  else
    live=$(routing_color)
    if [ "$live" = "$new" ]; then log "initial route may already serve traffic; retaining target and journal"; return 1; fi
  fi
  if running "$new"; then
    if [ "$operation" = deploy ]; then
      image=$(docker inspect -f '{{.Config.Image}}' "codex2api-$new") || return 1
      [ "$image" = "codex2api-sw:${requested:0:12}" ] || { log "unexpected live target; source safe, unrelated container left running"; return 1; }
    fi
    # A probe can fail because the receiver was replaced mid-check. Never
    # stop a different boot just because it has the same name and image.
    target_unchanged || { log "receiver identity changed; keeping replacement and journal"; return 1; }
    docker stop -t 60 "codex2api-$new" >/dev/null || return 1
  fi
  rm -f "$PENDING" || return 1
  log "cutover canceled; old route $old retained"
  return 1
}

retire_source(){
  local rc
  if [ "$old" != none ]; then
    running "$old"; rc=$?
    case "$rc" in 0)
      log "draining $old after verified switch to $new"
      sleep 5
      # Do not retire a working source if the receiver lost configuration or
      # access to a required store after nginx switched.
      verify_target_settings || { log "receiver no longer ready; restoring source"; abort_before_stop; return 1; }
      # Allow the 25s HTTP drain, 6s join and 12s seal/rank flush, plus shutdown margin.
      docker stop -t 60 "codex2api-$old" >/dev/null || {
        if running "$old" && wait_health "codex2api-$old"; then abort_before_stop; fi
        return 1
      } ;;
      1) ;; *) log "cannot verify source container; keeping service and journal"; return 1;;
    esac
    running "$old"; rc=$?
    [ "$rc" = 1 ] || { log "source not confirmed stopped; no promotion attempted"; return 1; }
  fi
  persist_transition promoting
}

promote_target(){
  local state rc
  if [ "$protocol" = planned ]; then
    running "$old"; rc=$?
    [ "$rc" = 1 ] || { log "source not positively stopped; refusing to take ownership"; return 1; }
    wait_health "codex2api-$new" || return 1
    state=$(control_state "$new") || return 1
    case "$state" in "$new_role active") ;; "$new_role prepared")
      local attempts
      for attempts in $(seq 1 32); do
        source_unchanged && target_unchanged || { log "owner identity changed during promotion"; return 1; }
        running "$old"; rc=$?
        [ "$rc" = 1 ] || { log "source is live or unverifiable; no takeover"; return 1; }
        if control "$new" promote 2>/dev/null; then break; fi
        # Re-read the receiver after an ambiguous command result. A successful
        # promotion whose reply was lost must not be projected as a dirty takeover.
        state=$(control_state "$new") || return 1
        if [ "$state" = "$new_role active" ]; then break; fi
        [ "$state" = "$new_role prepared" ] || return 1
        source_unchanged && target_unchanged || return 1
        running "$old"; rc=$?
        [ "$rc" = 1 ] || return 1
        # Abandon is a storage CAS. It rejects a sealed source (use promote),
        # a fresh lease, a different writer token or a different standby.
        if control "$new" abandon 2>/dev/null; then
          log "cold takeover completed after the source stopped and its writer lease expired. The unsealed tail and old quarantines were not restored."
          break
        fi
        if [ "$attempts" = 1 ]; then
          log "no sealed checkpoint yet; keeping $new serving and waiting for an eligible fenced recovery"
        fi
        if [ "$attempts" = 32 ]; then
          log "recovery still fenced or unavailable; $new remains serving. Repeat the same command to resume."
          return 1
        fi
        sleep 3
      done
      state=$(control_state "$new") || return 1
      [ "$state" = "$new_role active" ] || return 1 ;;
      *) log "unexpected receiver phase after drain: $state"; return 1 ;;
    esac
  fi
  persist_transition finished
}

transition(){
  # All post-switch failures preserve the journal for the SAME request. Do not
  # start another deploy over a receiver whose writer promotion is unresolved.
  while :; do
    # A restarted container is a different checkpoint owner even with the same image.
    if [ "$step" != finished ] && { ! source_unchanged || ! target_unchanged; }; then
      log "a journaled container identity changed; leaving current route and both owners intact"
      return 1
    fi
    case "$step" in
      begin) begin_source || { log "source could not enter handoff"; abort_before_stop; return 1; };;
      start) start_target || { log "receiver failed to start"; abort_before_stop; return 1; };;
      check) check_target || { log "receiver failed preparation or health validation"; abort_before_stop; return 1; };;
      switching) switch_target || { log "new route failed acceptance"; abort_before_stop; return 1; };;
      switched) mark_active "$new" && persist_transition retiring || return 1;;
      retiring) retire_source || return 1;;
      promoting) promote_target || return 1;;
      canceling|reverting) finish_cancel; return 1;;
      finished) return 0;;
      *) log "invalid journal phase"; return 1;;
    esac
  done
}
