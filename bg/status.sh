#!/bin/bash
. /opt/codex2api-session-window/bg/lib.sh
echo "version=$(live_version) active=$(active) sha=$(cat $BG/active_sha 2>/dev/null)"
echo "recent versions:"; tail -5 $VHIST 2>/dev/null | sed "s/^/  /"
docker ps -a --filter name=codex2api --filter name=c2s-proxy --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
