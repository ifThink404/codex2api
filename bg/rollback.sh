#!/bin/bash
# Switch to the retained previous container using the same fenced protocol.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
exec 9>"$BG/.lock"
flock -n 9 || { echo "FAILED lock busy"; exit 3; }
if [ ! -e "$PENDING" ]; then
  CUR=$(active) || exit 1
  [[ "$CUR" == green || "$CUR" == blue ]] || { echo "FAILED no current deployment"; exit 1; }
  PREV=$(other "$CUR")
  docker container inspect "codex2api-$PREV" >/dev/null 2>&1 || { echo "FAILED no retained previous container"; exit 1; }
fi
init_transition rollback previous rollback || exit 1
transition || exit 1
tag=$(docker inspect -f '{{.Config.Image}}' "codex2api-$new") || exit 1
if [[ "$tag" =~ ^codex2api-sw:([0-9a-f]{7,64})$ ]]; then
  sha=$(awk -v short="${BASH_REMATCH[1]}" 'index($3,short)==1{full=$3} END{print full}' "$VHIST" 2>/dev/null) || sha=''
  printf '%s\n' "${sha:-${tag#codex2api-sw:}}" > "$BG/active_sha" || exit 1
else
  printf 'unknown\n' > "$BG/active_sha" || exit 1
fi
rm -f "$PENDING" || exit 1
echo "OK rolled back: version=$(live_version) active=$new"
