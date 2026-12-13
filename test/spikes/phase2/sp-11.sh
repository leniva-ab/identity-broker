#!/usr/bin/env bash
# SP-11 (with owner, separate cmux terminal; App deploy-gate + smee): deployment protection rule answered by the broker.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need_role deploy-gate
sp_begin 11 "deploy-gate answers a deployment protection rule through smee" \
  "Role deploy-gate installed on $ORG/$SPIKE_A and enabled as a protection rule on environment gcp-dev (RUNBOOK). Webhooks arrive over smee.io and smeefwd. The deploy.yml workflow deploys to gcp-dev."
gh api -X PUT "repos/$ORG/$SPIKE_A/environments/gcp-dev" >/dev/null
rules=$(gh api "repos/$ORG/$SPIKE_A/environments/gcp-dev/deployment_protection_rules" --jq '[.custom_deployment_protection_rules[]?.app.slug] | join(",")')
sp_row "protection rules on gcp-dev" "${rules:-none}"
case $rules in *deploy-gate*) ;; *) sp_end FAIL "The deploy-gate rule is not enabled on gcp-dev (RUNBOOK step); nothing was tested."; exit 1 ;; esac

before=$(audit | jq -s '[.[] | select(.Kind == "webhook" and .Role == "deploy-gate")] | length')
gh workflow run deploy.yml --repo "$ORG/$SPIKE_A" --ref main
deadline=$((SECONDS + 180))
until [ "$(audit | jq -s '[.[] | select(.Kind == "webhook" and .Role == "deploy-gate")] | length')" -gt "$before" ]; do
  [ $SECONDS -lt $deadline ] || { sp_row "webhook audit record" "none within 180 s"; sp_end FAIL "No webhook reached the broker: check smeefwd and the smee body bytes (R4 fallback: cloudflared, owner approval N9)."; exit 1; }
  pace
done
rec=$(audit | jq -s -c '[.[] | select(.Kind == "webhook" and .Role == "deploy-gate")] | last')
sp_row "broker audit" "$(jq -c '{decision: .Decision, outcome: .Detail.outcome, reason: .Detail.reason, answered: .Detail.answered, event: .Detail.event}' <<<"$rec")"
run=$(gh run list --repo "$ORG/$SPIKE_A" --workflow deploy.yml --limit 1 --json databaseId,createdAt)
created=$(jq -r '.[0].createdAt' <<<"$run")
latency=$(jq -r --arg c "$created" '((.Time | sub("\\.[0-9]+Z$"; "Z") | fromdate) - ($c | fromdate))' <<<"$rec")
sp_row "answer latency (run created to audit record)" "${latency} s; GitHub's limit for answering is not asserted here, compare with its documentation"
rid_run=$(jq -r '.[0].databaseId' <<<"$run")
gh run watch "$rid_run" --repo "$ORG/$SPIKE_A" --exit-status >/dev/null 2>&1 || true
state=$(gh run view "$rid_run" --repo "$ORG/$SPIKE_A" --json status,conclusion --jq '"\(.status)/\(.conclusion)"')
sp_row "run $rid_run" "$state"
outcome=$(jq -r .Detail.outcome <<<"$rec")
if [ "$outcome" = approved ] || [ "$outcome" = rejected ]; then
  sp_end PASS "The broker answers deployment protection rules over the smee path (outcome $outcome); see the latency row for the limit check."
else
  sp_end PARTIAL "The webhook arrived but the outcome was $outcome; see the audit record."
fi
