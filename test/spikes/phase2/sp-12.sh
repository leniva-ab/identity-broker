#!/usr/bin/env bash
# SP-12 (with owner, separate cmux terminal; Apps org-admin for  and for the user aydabd): which webhook events arrive per owner kind.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need_role org-admin
user_repo=${SPIKE_USER_REPO:-$USER_OWNER/ibroker-spike-user}
sp_begin 12 "Webhook events per owner kind (organization vs user)" \
  "org-admin onboarded for $ORG and for the user $USER_OWNER (lib.sh onboard org-admin start aydabd), both installed on their spike repositories; webhooks over smee.io. The user half uses the public scratch repository $user_repo (owner creates it once)."
mark() { audit | jq -s '[.[] | select(.Kind == "webhook")] | length'; }
events() { # events <owner_id>: "event/action" values seen since the mark, comma separated
  audit | jq -s -r --argjson o "$1" --argjson skip "$2" '[.[] | select(.Kind == "webhook" and .OwnerID == $o)] | .[$skip:] | map("\(.Detail.event // "?")/\(.Detail.action // "?")") | unique | join(", ")'
}
org_id=$(uid "$ORG")
user_id=$(uid "$USER_OWNER")
waitfor() { # waitfor <n> <what>: until n more webhook records exist
  local want=$(( $1 + ${2:-1} )) deadline=$((SECONDS + 90))
  until [ "$(mark)" -ge "$want" ]; do [ $SECONDS -lt $deadline ] || return 1; done
}

m=$(mark)
rs=$(ruleset_put "$SPIKE_A" '{"name":"sp12-ruleset","target":"branch","enforcement":"disabled","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"}]}')
gh api -X PUT "repos/$ORG/$SPIKE_A/rulesets/$rs" --input - >/dev/null <<<'{"name":"sp12-ruleset-edited"}' || true
waitfor "$m" 1 || sp_row "org: ruleset edit" "no webhook within 90 s"
gh api -X DELETE "repos/$ORG/$SPIKE_A/rulesets/$rs" >/dev/null
sp_row "org: ruleset create, edit, delete" "events: $(events "$org_id" 0)"

m=$(mark)
gh api -X PUT "repos/$ORG/$SPIKE_A/branches/main/protection" --input - >/dev/null <<<'{"required_status_checks":null,"enforce_admins":false,"required_pull_request_reviews":null,"restrictions":null}' || true
gh api -X DELETE "repos/$ORG/$SPIKE_A/branches/main/protection" >/dev/null || true
waitfor "$m" 1 || true
sp_row "org: branch protection set and removed" "events since: $(events "$org_id" 0)"

echo "Owner step: remove $SPIKE_B from the org-admin installation, then add it back: https://github.com/organizations/$ORG/settings/installations" >&2
m=$(mark)
muximate cmux-browser-open "https://github.com/organizations/$ORG/settings/installations" || true
waitfor "$m" 2 || sp_row "org: installation repositories" "no webhook within 90 s"
sp_row "org: installation repositories edit" "events: $(events "$org_id" 0)"

m=$(mark)
gh api -X POST "repos/$user_repo/rulesets" --input - >/dev/null <<<'{"name":"sp12-user","target":"branch","enforcement":"disabled","rules":[{"type":"deletion"}]}' || sp_row "user: ruleset on $user_repo" "API call failed (does the repository exist?)"
waitfor "$m" 1 || sp_row "user: ruleset" "no webhook within 90 s"
sp_row "user: ruleset create" "events: $(events "$user_id" 0)"
for id in $(gh api "repos/$user_repo/rulesets" --jq '.[] | select(.name == "sp12-user") | .id'); do gh api -X DELETE "repos/$user_repo/rulesets/$id" >/dev/null; done

orgev=$(events "$org_id" 0)
userev=$(events "$user_id" 0)
sp_row "all events, organization owner" "${orgev:-none}"
sp_row "all events, user owner" "${userev:-none}"
if [ -n "$orgev" ] && [ -n "$userev" ]; then
  sp_end PASS "Both owner kinds deliver events over smee; the lists above are the guardrail inputs per owner kind (§9)."
elif [ -n "$orgev" ]; then
  sp_end PARTIAL "Only the organization delivers events; the guardrails of §9 do not cover user-owned owners."
else
  sp_end FAIL "No events arrived; check smeefwd and the webhook secret."
fi
