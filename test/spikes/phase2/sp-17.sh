#!/usr/bin/env bash
# SP-17 (parts a, b, c; with owner, separate cmux terminal; role reader): App rotation and promote.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

part=${1:-}
case $part in a | b | c) ;; *) die "usage: sp-17.sh a|b|c   (a: check the first App; b: rotate; c: promote)" ;; esac
export SP_KEEP=1
sp_begin 17 "Rotating the reader App: -2 name, install, promote" \
  "(a) reader onboarded as $ORG-reader; (b) \`lib.sh onboard reader rotate\` creates $ORG-reader-2 and the owner installs it; (c) \`lib.sh onboard reader promote\`. Rows of earlier parts are kept."
req=$(jq -n --arg a "$SPIKE_A" '{repositories: [$a], permissions: {contents: "read"}}')
case $part in
  a)
    need_role reader
    mint reader <(claims reader) <(echo "$req") >/dev/null || die "mint reader: $BODY"
    revoke >/dev/null
    sp_row "(a) App ID of $ORG-reader, mint reader" "$(app_id_of reader false), 200"
    sp_end PARTIAL "(a) recorded; (b) and (c) open."
    ;;
  b)
    need_role reader
    audit_has reader true || die "run first: test/spikes/phase2/lib.sh onboard reader rotate (owner click)"
    slugs=$(gh api "orgs/$ORG/installations" --jq '[.installations[].app_slug | select(startswith("'"$ORG"'-reader"))] | sort | join(", ")')
    sp_row "(b) names accepted by GitHub; installed Apps" "$ORG-reader-2 created (App ID $(app_id_of reader true)); installations: $slugs"
    mint reader <(claims reader) <(echo "$req") >/dev/null || die "mint reader: $BODY"
    revoke >/dev/null
    sp_row "(b) mint reader before promote (the old App serves)" "200"
    sp_end PARTIAL "(b) recorded; (c) open."
    ;;
  c)
    audit | jq -e -s 'any(.[]; .Kind == "onboarding" and .Detail.event == "promote")' >/dev/null || die "run first: test/spikes/phase2/lib.sh onboard reader promote"
    new=$(audit | jq -s -r '[.[] | select(.Kind == "onboarding" and .Detail.event == "promote" and .Role == "reader")] | last | .Detail.app_id')
    mint reader <(claims reader) <(echo "$req") >/dev/null || die "mint reader: $BODY"
    revoke >/dev/null
    sp_row "(c) promote audit: live App ID; mint reader after promote" "$new (rotation App $(app_id_of reader true)); 200"
    if [ "$new" = "$(app_id_of reader true)" ]; then
      sp_end PASS "Both names are accepted, both Apps coexist, and promote switches exchanges to the new App without an outage (§7.1)."
    else
      sp_end FAIL "The promoted App is not the rotation App; see the audit."
    fi
    ;;
esac
