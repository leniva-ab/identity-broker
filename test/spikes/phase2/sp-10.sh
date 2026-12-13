#!/usr/bin/env bash
# SP-10 (with owner, separate cmux terminal; App pr-author): enablePullRequestAutoMerge with SQUASH and expectedHeadOid.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need_role pr-author
sp_begin 10 "pr-author App enables auto-merge (SQUASH, expectedHeadOid)" \
  "$ORG/$SPIKE_A allows auto-merge (lib.sh repos) and a ruleset requires the check sp10-check, which never reports, so the PR stays pending."
ruleset_clear "$SPIKE_A"
ruleset_put "$SPIKE_A" '{"name":"sp10-required-check","target":"branch","enforcement":"active",
  "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
  "rules":[{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":false,
  "required_status_checks":[{"context":"sp10-check"}]}}]}' >/dev/null
read -r pr sha < <(open_pr "$SPIKE_A" "sp10-$(date +%s)" "test: SP-10 auto-merge")
[ -n "${pr:-}" ] || die "could not open the PR"
node_id=$(gh api "repos/$ORG/$SPIKE_A/pulls/$pr" --jq .node_id)
sp_row "open PR #$pr (head $sha)" "opened"
req=$(jq -n --arg a "$SPIKE_A" '{repositories: [$a], permissions: {pull_requests: "write", contents: "write"}}')
mint pr-author <(claims pr-author) <(echo "$req") >/dev/null || { sp_row "mint pr-author" "denied: $BODY"; sp_end FAIL "No token, so auto-merge is untested."; exit 1; }
sp_row "mint pr-author (pull_requests, contents: write)" "200"
mutation=$(jq -n --arg id "$node_id" --arg oid "$sha" '{query: "mutation($id:ID!,$oid:GitObjectID!){enablePullRequestAutoMerge(input:{pullRequestId:$id,mergeMethod:SQUASH,expectedHeadOid:$oid}){pullRequest{autoMergeRequest{enabledAt mergeMethod}}}}", variables: {id: $id, oid: $oid}}')
gh_call POST /graphql "$mutation"
sp_row "GraphQL enablePullRequestAutoMerge SQUASH" "$STATUS $(jq -c '.errors // .data' <<<"$BODY")"
revoke >/dev/null
auto=$(gh pr view "$pr" --repo "$ORG/$SPIKE_A" --json autoMergeRequest --jq '.autoMergeRequest.mergeMethod // "null"')
sp_row "gh pr view --json autoMergeRequest" "$auto"
gh api -X PATCH "repos/$ORG/$SPIKE_A/pulls/$pr" -f state=closed >/dev/null
ruleset_clear "$SPIKE_A"
if [ "$auto" = SQUASH ]; then
  sp_end PASS "The App can enable squash auto-merge with expectedHeadOid; the pr-author flow of §7A holds."
else
  sp_end FAIL "Auto-merge was not enabled (see the GraphQL result); the pr-author flow needs another merge path."
fi
