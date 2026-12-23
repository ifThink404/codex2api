#!/bin/bash
# Usage: deploy.sh <commit> [srcdir]. Repeat the same invocation to resume.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
exec 9>"$BG/.lock"
flock -n 9 || { echo "FAILED lock busy"; exit 3; }
SHA=${1:-}
[[ "$SHA" =~ ^[a-zA-Z0-9._-]+$ ]] || { echo "usage: deploy.sh <commit> [srcdir]"; exit 2; }
SRC=${2:-$APP_DIR/releases/$SHA}
IMG=codex2api-sw:${SHA:0:12}
if [ -e "$PENDING" ]; then
  init_transition deploy "$SHA" unused || exit 1
else
  VER=$(next_version) || exit 1
  log "build $IMG from $SRC (version=$VER sha=${SHA:0:12})"
  docker build -q --build-arg "BUILD_VERSION=$VER" --build-arg "BUILD_SHA=${SHA:0:12}" -t "$IMG" "$SRC" >/dev/null || { echo "FAILED build; source retained"; exit 1; }
  init_transition deploy "$SHA" "$VER" || exit 1
fi
transition || exit 1
printf '%s\n' "$SHA" > "$BG/active_sha" || exit 1
# Keep the same human-readable label if bookkeeping is resumed after a crash.
if ! awk -v label="$version" -v sha="$SHA" '$1==label && $3==sha {found=1} END {exit !found}' "$VHIST" 2>/dev/null; then
  record_version "$version" "$SHA" "$new" "$IMG" || { log "cutover done; repeat to finish version bookkeeping"; exit 1; }
fi
rm -f "$PENDING" || exit 1
cleanup_images || true
ls -1dt "$APP_DIR"/releases/*/ 2>/dev/null | tail -n +4 | xargs -r rm -rf
echo "OK version=$version active=$new image=$IMG"
