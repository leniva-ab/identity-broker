#!/usr/bin/env bash
# SP-16 (parts a, b, c; with owner, separate cmux terminal): reader metadata scope, check-runs while waiting, deploy from a tag.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

part=${1:-}
case $part in a | b | c) ;; *) die "usage: sp-16.sh a|b|c   (a: reader; b and c: deploy-gate, RUNBOOK)" ;; esac
export SP_KEEP=1
sp_begin 16 "Token scope and deployment edge cases" \
  "(a) role reader with permissions {metadata: read}; (b) deploy-gate rule on gcp-dev, a deploy job waiting; (c) a deployment from the tag v0.0.0-sp16. Run in three parts; rows of earlier parts are kept."
case $part in
  a)
    need_role reader
    req=$(jq -n --arg a "$SPIKE_A" '{repositories: [$a], permissions: {metadata: "read"}}')
    mint reader <(claims reader) <(echo "$req") >/dev/null || { sp_row "(a) mint reader metadata: read" "denied: $BODY"; sp_end PARTIAL "(a) the broker denied a metadata-only request."; exit 1; }
    gh_call GET "/repos/$ORG/$SPIKE_A/rules/branches/main"; r1=$STATUS
    gh_call GET "/repos/$ORG/$SPIKE_A/branches/main"; r2=$STATUS
    revoke >/dev/null
    sp_row "(a) GET rules/branches/main with metadata: read" "$r1"
    sp_row "(a) GET branches/main with metadata: read" "$r2"
    sp_end PARTIAL "(a) done, (b) and (c) open. The two status codes decide whether the broker's branch checks run on metadata: read alone."
    ;;
  b)
    need_role deploy-gate
    before=$(gh run list --repo "$ORG/$SPIKE_A" --workflow deploy.yml --limit 1 --json databaseId --jq '.[0].databaseId // 0')
    gh workflow run deploy.yml --repo "$ORG/$SPIKE_A" --ref main
    sha=$(gh api "repos/$ORG/$SPIKE_A/git/ref/heads/main" --jq .object.sha)
    run=$before
    deadline=$((SECONDS + 120))
    until [ "$run" != "$before" ]; do
      [ $SECONDS -lt $deadline ] || die "no new deploy run appeared"
      pace
      run=$(gh run list --repo "$ORG/$SPIKE_A" --workflow deploy.yml --limit 1 --json databaseId --jq '.[0].databaseId // 0')
    done
    deadline=$((SECONDS + 120))
    while :; do
      st=$(gh run view "$run" --repo "$ORG/$SPIKE_A" --json status --jq .status)
      if [ "$st" = waiting ] || [ "$st" = completed ]; then break; fi
      [ $SECONDS -lt $deadline ] || die "the deploy run never reached waiting"
      pace
    done
    sp_row "(b) deploy run status when checked" "$st"
    runs=$(gh api "repos/$ORG/$SPIKE_A/commits/$sha/check-runs" --jq '[.check_runs[] | "\(.name):\(.status)"] | join(", ")')
    sp_row "(b) check-runs of the commit while the deploy waits" "${runs:-none}"
    sp_end PARTIAL "(b) recorded. Whether a waiting check run exists decides if deploy-gate must skip its own run (deploygate.go) or not."
    ;;
  c)
    need_role deploy-gate
    sha=$(gh api "repos/$ORG/$SPIKE_A/git/ref/heads/main" --jq .object.sha)
    gh api -X DELETE "repos/$ORG/$SPIKE_A/git/refs/tags/v0.0.0-sp16" >/dev/null 2>&1 || true
    gh api -X POST "repos/$ORG/$SPIKE_A/git/refs" -f ref=refs/tags/v0.0.0-sp16 -f sha="$sha" >/dev/null
    before=$(gh run list --repo "$ORG/$SPIKE_A" --workflow deploy.yml --limit 1 --json databaseId --jq '.[0].databaseId // 0')
    gh workflow run deploy.yml --repo "$ORG/$SPIKE_A" --ref v0.0.0-sp16
    run=$before
    deadline=$((SECONDS + 120))
    until [ "$run" != "$before" ]; do
      [ $SECONDS -lt $deadline ] || die "no run appeared for the tag"
      pace
      run=$(gh run list --repo "$ORG/$SPIKE_A" --workflow deploy.yml --limit 1 --json databaseId --jq '.[0].databaseId // 0')
    done
    gh run watch "$run" --repo "$ORG/$SPIKE_A" --exit-status >/dev/null || true
    ref=$(gh api "repos/$ORG/$SPIKE_A/deployments?environment=gcp-dev&ref=v0.0.0-sp16" --jq '.[0].ref')
    sp_row "(c) deployment.ref of a deploy from the tag" "$ref"
    sp_end PARTIAL "(c) recorded. deployment.ref shows which ref form deploy-gate's MatchDeployment sees for tag deployments (v1 rejects them)."
    ;;
esac
