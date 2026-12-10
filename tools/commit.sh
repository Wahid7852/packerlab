#!/usr/bin/env bash
# usage: tools/commit.sh "subject" path...   one signed commit, spaced at least GAP seconds after the previous one
set -euo pipefail
GAP="${GAP:-45}"
msg="$1"; shift
last=$(git log -1 --format=%ct 2>/dev/null || echo 0); now=$(date +%s); wait=$(( last + GAP - now ))
[ "$wait" -gt 0 ] && sleep "$wait"
git add -- "$@" && git commit -s -q -m "$msg" && git log -1 --format='%h %G? %s'
