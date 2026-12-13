#!/usr/bin/env bash
# SP-4 (with owner, separate cmux terminal; App pr-author): can the pr-author App approve a PR so a 1-approval ruleset is satisfied?
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need_role pr-author
sp_begin 4 "pr-author App approves a PR under a one-approval ruleset" \
  "Laptop broker (RUNBOOK). Ruleset on $ORG/$SPIKE_A requires 1 approving review. The owner's gh session opens the PR; the App token comes from \`mint pr-author\`."

ruleset_clear "$SPIKE_A"
ruleset_put "$SPIKE_A" '{"name":"sp4-one-approval","target":"branch","enforcement":"active",
  "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
  "rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":false,
  "require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":false}}]}' >/dev/null
read -r pr _ < <(open_pr "$SPIKE_A" "sp4-$(date +%s)" "test: SP-4 approval")
[ -n "${pr:-}" ] || die "could not open the PR"
sp_row "open PR #$pr in $SPIKE_A as the owner" "opened"

req=$(jq -n --arg a "$SPIKE_A" '{repositories: [$a], permissions: {pull_requests: "write"}}')
if mint pr-author <(claims pr-author) <(echo "$req"); then sp_row "mint pr-author (pull_requests: write)" "200 $BODY"; else sp_row "mint pr-author" "denied: $BODY"; fi
[ -n "$TOKEN" ] || { sp_end FAIL "The App token could not be minted; the approval path is untested."; exit 1; }
gh_call POST "/repos/$ORG/$SPIKE_A/pulls/$pr/reviews" '{"event":"APPROVE"}'
review=$STATUS
sp_row "POST pulls/$pr/reviews event=APPROVE" "$review"
revoke >/dev/null
sp_row "DELETE /installation/token" "$STATUS"

view=$(gh pr view "$pr" --repo "$ORG/$SPIKE_A" --json reviewDecision,mergeStateStatus)
decision=$(jq -r .reviewDecision <<<"$view")
state=$(jq -r .mergeStateStatus <<<"$view")
sp_row "gh pr view --json reviewDecision,mergeStateStatus" "reviewDecision=$decision mergeStateStatus=$state"
gh api -X PATCH "repos/$ORG/$SPIKE_A/pulls/$pr" -f state=closed >/dev/null
ruleset_clear "$SPIKE_A"
if [ "$review" = 200 ] && [ "$decision" = APPROVED ] && [ "$state" != BLOCKED ]; then
  sp_end PASS "The pr-author App satisfies a one-approval rule, so §7A's approval path holds."
else
  sp_end FAIL "An App approval does not unblock the PR; the approval design in §7A needs another actor."
fi
