#!/usr/bin/env bash
# SP-8 (AUTOMATED): real OIDC claims of a reusable workflow on a protected and an unprotected branch.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need gh
sp_begin 8 "OIDC claims of a reusable workflow (ref_protected, job_workflow_ref, job_workflow_sha, runner_environment)" \
  "Workflow call-claims.yml in $ORG/$SPIKE_A calls $ORG/$SPIKE_B/.github/workflows/claims.yml@main. Run by workflow_dispatch on main (protected by a ruleset) and on sp8-unprotected. The job prints decoded claims, never the token. Needs \`lib.sh repos\` first."
ruleset_clear "$SPIKE_A"
ruleset_put "$SPIKE_A" '{"name":"sp8-protect-main","target":"branch","enforcement":"active",
  "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
  "rules":[{"type":"deletion"},{"type":"non_fast_forward"}]}' >/dev/null
base=$(gh api "repos/$ORG/$SPIKE_A/git/ref/heads/main" --jq .object.sha)
gh api -X DELETE "repos/$ORG/$SPIKE_A/git/refs/heads/sp8-unprotected" >/dev/null 2>&1 || true
gh api -X POST "repos/$ORG/$SPIKE_A/git/refs" -f ref=refs/heads/sp8-unprotected -f sha="$base" >/dev/null

latest() {
  gh run list --repo "$ORG/$SPIKE_A" --workflow call-claims.yml --branch "$1" --limit 1 --json databaseId --jq '.[0].databaseId // 0'
}
line_main="" line_unprotected=""
for branch in main sp8-unprotected; do
  before=$(latest "$branch")
  gh workflow run call-claims.yml --repo "$ORG/$SPIKE_A" --ref "$branch"
  run=$before
  deadline=$((SECONDS + 120))
  until [ "$run" != "$before" ]; do
    [ $SECONDS -lt $deadline ] || die "no run appeared for $branch"
    pace
    run=$(latest "$branch")
  done
  gh run watch "$run" --repo "$ORG/$SPIKE_A" --exit-status >/dev/null || true
  line=$(gh run view "$run" --repo "$ORG/$SPIKE_A" --log | grep -o 'CLAIM ref=refs/.*' | head -1 || true)
  sp_row "run $run on $branch" "${line:-no CLAIM line}"
  case $branch in main) line_main=$line ;; *) line_unprotected=$line ;; esac
done
ruleset_clear "$SPIKE_A"
if [[ ${line_main:-} == *"ref_protected=true"* && ${line_unprotected:-} == *"ref_protected=false"* && ${line_main:-} == *"job_workflow_ref=$ORG/$SPIKE_B/.github/workflows/claims.yml@"* ]]; then
  sp_end PASS "ref_protected follows the ruleset and job_workflow_ref names the called workflow; the policy matchers of §7 are valid. See the table for job_workflow_sha and runner_environment."
else
  sp_end FAIL "A claim differs from §7's assumption; compare the table with the policy matchers."
fi
