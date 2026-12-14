#!/usr/bin/env bash
# SP-9 (with owner, separate cmux terminal; any App): the manifest conversion is accepted and carries metadata: read.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

[ -n "${1:-}" ] || die "usage: sp-9.sh <role>   (an already onboarded role, for example reader)"
role=$1
need_role "$role"
sp_begin 9 "Manifest conversion accepted by the broker; metadata: read in the conversion" \
  "Role $role onboarded through the laptop broker with an owner click (lib.sh onboard $role)."
rec=$(audit | jq -s -c --arg r "$role" '[.[] | select(.Kind == "onboarding" and .Role == $r and .Detail.event == "result")] | last')
mismatch=$(audit | jq -s '[.[] | select(.Reason == "MANIFEST_MISMATCH")] | length')
sp_row "audit: result record" "$(jq -c '{decision: .Decision, reason: .Reason, app_id: .Detail.app_id, owner_id: .OwnerID}' <<<"$rec")"
sp_row "audit: MANIFEST_MISMATCH records" "$mismatch"
sp_row "owner.id" "$(jq -r .OwnerID <<<"$rec") (expected $(uid "$ORG"))"
# The broker compares the conversion's permissions with the manifest's default_permissions, and
# every manifest asks for metadata: read, so an accepted result means GitHub returned it.
if [ "$(jq -r .Decision <<<"$rec")" = allow ] && [ "$mismatch" = 0 ] && [ "$(jq -r .OwnerID <<<"$rec")" = "$(uid "$ORG")" ]; then
  sp_row "metadata: read in the conversion" "present (the manifest asks for it and the comparison passed)"
  sp_end PASS "GitHub's conversion matches the manifest, including metadata: read; no manifest or comparison change needed (ledger T13 note)."
else
  sp_end FAIL "The conversion did not match the manifest; see the audit record. The comparison in the agent must allow what GitHub adds (ledger T13 note)."
fi
