#!/usr/bin/env bash
# SP-6 (with owner, separate cmux terminal; App reader): token lifetime after DELETE /installation/token.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need_role reader
sp_begin 6 "A revoked installation token stops working" \
  "Laptop broker (RUNBOOK), role reader on $ORG/$SPIKE_A. The deadline for the token to die after revoke is 30 s."
req=$(jq -n --arg a "$SPIKE_A" '{repositories: [$a], permissions: {contents: "read"}}')
mint reader <(claims reader) <(echo "$req") >/dev/null || die "mint reader: $BODY"
sp_row "mint reader" "200"
gh_call GET /installation/repositories
sp_row "GET /installation/repositories" "$STATUS"
first=$STATUS
revoke >/dev/null
sp_row "DELETE /installation/token" "$STATUS"
revoked=$STATUS
t0=$(now_ms)
deadline=$((SECONDS + 30))
gh_call GET /installation/repositories
until [ "$STATUS" = 401 ] || [ $SECONDS -ge $deadline ]; do
  pace
  gh_call GET /installation/repositories
done
elapsed=$(($(now_ms) - t0))
sp_row "poll GET /installation/repositories until 401 (30 s deadline)" "$STATUS after ${elapsed} ms"
if [ "$first" = 200 ] && [ "$revoked" = 204 ] && [ "$STATUS" = 401 ]; then
  sp_end PASS "Revoke is effective in ${elapsed} ms; the broker's revoke-on-audit-failure path (§9) holds."
else
  sp_end FAIL "A revoked token stayed valid (last status $STATUS); the fail-closed revoke in §9 does not hold."
fi
