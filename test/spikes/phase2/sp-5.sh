#!/usr/bin/env bash
# SP-5 (with owner, separate cmux terminal; throwaway App via appprobe): can an App delete itself with DELETE /app?
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

sp_begin 5 "An App deletes itself with DELETE /app" \
  "appprobe (R5) makes a throwaway App through the manifest flow on 127.0.0.1:8090 and keeps its key in memory only. It is not a broker role."
log=$(mktemp)
# shellcheck disable=SC2016
SP_CLEANUP='rm -f "$log"'
(cd "$ROOT" && go run ./test/spikes/phase2/cmd/appprobe -probe delete-app -org "$ORG") >"$log" 2>&1 &
probe=$!
deadline=$((SECONDS + 120))
until grep -q '^open http' "$log"; do
  kill -0 "$probe" 2>/dev/null || { cat "$log" >&2; die "appprobe stopped"; }
  [ $SECONDS -lt $deadline ] || die "appprobe did not start within 2 minutes"
  pace
done
muximate cmux-browser-open http://127.0.0.1:8090/ || echo "open http://127.0.0.1:8090/ yourself"
echo "Click 'Continue to GitHub', then 'Create GitHub App'." >&2
rc=0
wait "$probe" || rc=$?
while IFS= read -r l; do
  case $l in
    "GET /app before delete: "*) sp_row "GET /app with the App JWT before the delete (control)" "${l##*: }" ;;
    "DELETE /app: "*) sp_row "DELETE /app with the App JWT" "${l#DELETE /app: }" ;;
    "GET /app after delete: "*) sp_row "GET /app with the App JWT after the delete" "${l##*: }" ;;
    "App "*) sp_row "manifest conversion" "$l" ;;
  esac
done <"$log"
if [ "$rc" = 0 ] && grep -q '^PASS' "$log"; then
  sp_end PASS "DELETE /app works with the App's own JWT: Apps can be removed by script, and the owner needs no click to delete test Apps."
else
  sp_end FAIL "DELETE /app did not delete the App; the owner must delete test Apps in the browser (N1)."
fi
