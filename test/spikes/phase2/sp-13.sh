#!/usr/bin/env bash
# SP-13 (with owner, separate cmux terminal; App governance): a required check from the governance App ID.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need_role governance
sp_begin 13 "A ruleset requiring pr-policy from the governance App" \
  "Ruleset on $ORG/$SPIKE_A requires the check pr-policy with integration_id = the governance App ID. The workflow sp13-check.yml posts a check named pr-policy with GITHUB_TOKEN; the broker token posts the second one."
app_id=$(app_id_of governance false)
[ -n "$app_id" ] || die "no governance App ID in the audit"
ruleset_clear "$SPIKE_A"
ruleset_put "$SPIKE_A" "$(jq -n --argjson id "$app_id" '{name:"sp13-required-check",target:"branch",enforcement:"active",
  conditions:{ref_name:{include:["~DEFAULT_BRANCH"],exclude:[]}},
  rules:[{type:"required_status_checks",parameters:{strict_required_status_checks_policy:false,required_status_checks:[{context:"pr-policy",integration_id:$id}]}}]}')" >/dev/null
read -r pr sha < <(open_pr "$SPIKE_A" "sp13-$(date +%s)" "test: SP-13 required check")
[ -n "${pr:-}" ] || die "could not open the PR"
sp_row "open PR #$pr (head $sha); governance App ID" "$app_id"
deadline=$((SECONDS + 180))
run=""
until [ -n "$run" ]; do
  [ $SECONDS -lt $deadline ] || die "the sp13-check workflow did not start"
  run=$(gh run list --repo "$ORG/$SPIKE_A" --workflow sp13-check.yml --commit "$sha" --limit 1 --json databaseId --jq '.[0].databaseId // empty')
  [ -n "$run" ] || pace
done
gh run watch "$run" --repo "$ORG/$SPIKE_A" --exit-status >/dev/null || true
state1=$(gh pr view "$pr" --repo "$ORG/$SPIKE_A" --json mergeStateStatus --jq .mergeStateStatus)
sp_row "after the GITHUB_TOKEN pr-policy check" "mergeStateStatus=$state1 (BLOCKED expected)"
req=$(jq -n --arg a "$SPIKE_A" '{repositories: [$a], permissions: {checks: "write"}}')
mint governance <(claims governance) <(echo "$req") >/dev/null || { sp_row "mint governance" "denied: $BODY"; sp_end FAIL "No governance token."; exit 1; }
gh_call POST "/repos/$ORG/$SPIKE_A/check-runs" "$(jq -n --arg s "$sha" '{name:"pr-policy",head_sha:$s,status:"completed",conclusion:"success"}')"
sp_row "POST check-runs pr-policy with the governance token" "$STATUS"
revoke >/dev/null
state2=$(gh pr view "$pr" --repo "$ORG/$SPIKE_A" --json mergeStateStatus --jq .mergeStateStatus)
sp_row "after the governance check" "mergeStateStatus=$state2 (not BLOCKED expected)"
gh api -X PATCH "repos/$ORG/$SPIKE_A/pulls/$pr" -f state=closed >/dev/null
ruleset_clear "$SPIKE_A"
if [ "$state1" = BLOCKED ] && [ "$state2" != BLOCKED ]; then
  sp_end PASS "Only a check from the governance App satisfies the rule; pr-policy cannot be forged by a workflow's GITHUB_TOKEN (§7A)."
else
  sp_end FAIL "The required check does not bind to the App ID (before=$state1, after=$state2); the governance design in §7A needs rework."
fi
