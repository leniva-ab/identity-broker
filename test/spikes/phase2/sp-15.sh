#!/usr/bin/env bash
# SP-15 (AUTOMATED, the owner's gh session): are REST commits authored as dependabot[bot] verified?
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need gh
sp_begin 15 "REST commits authored as dependabot[bot]: verification" \
  "Branch dependabot/spike of $ORG/$SPIKE_A. With the owner's token: POST git/commits and PUT contents, both with author and committer dependabot[bot] (49699333+dependabot[bot]@users.noreply.github.com). Needs lib.sh repos first."
email='49699333+dependabot[bot]@users.noreply.github.com'
date=$(date -u +%Y-%m-%dT%H:%M:%SZ)
base=$(gh api "repos/$ORG/$SPIKE_A/git/ref/heads/main" --jq .object.sha)
tree=$(gh api "repos/$ORG/$SPIKE_A/git/commits/$base" --jq .tree.sha)
gh api -X DELETE "repos/$ORG/$SPIKE_A/git/refs/heads/dependabot/spike" >/dev/null 2>&1 || true
who=$(jq -n --arg e "$email" --arg d "$date" '{name: "dependabot[bot]", email: $e, date: $d}')
c1=$(jq -n --arg t "$tree" --arg b "$base" --argjson w "$who" '{message: "build(deps): spike commit via git/commits", tree: $t, parents: [$b], author: $w, committer: $w}' |
  gh api -X POST "repos/$ORG/$SPIKE_A/git/commits" --input -)
v1=$(jq -r '.verification | "verified=\(.verified) reason=\(.reason)"' <<<"$c1")
sp_row "POST git/commits (author and committer dependabot[bot])" "$v1"
gh api -X POST "repos/$ORG/$SPIKE_A/git/refs" -f ref=refs/heads/dependabot/spike -f sha="$(jq -r .sha <<<"$c1")" >/dev/null
c2=$(jq -n --arg e "$email" --arg c "$(printf 'sp15 %s\n' "$date" | base64)" \
  '{message: "build(deps): spike commit via contents", content: $c, branch: "dependabot/spike", author: {name: "dependabot[bot]", email: $e}, committer: {name: "dependabot[bot]", email: $e}}' |
  gh api -X PUT "repos/$ORG/$SPIKE_A/contents/spike/sp15.txt" --input -)
v2=$(jq -r '.commit.verification | "verified=\(.verified) reason=\(.reason)"' <<<"$c2")
sp_row "PUT contents (author and committer dependabot[bot])" "$v2"
author_id=$(gh api "repos/$ORG/$SPIKE_A/commits/$(jq -r .commit.sha <<<"$c2")" --jq '.author.id // "none"')
sp_row "GitHub's author user ID of the forged commit" "$author_id (dependabot is 49699333)"
if [[ $v1 == *verified=true* || $v2 == *verified=true* ]]; then
  sp_end PASS "Forged bot commits come out VERIFIED: deps-approve stays blocked and the ledger T14 ruleset fallback is required."
else
  sp_end PASS "Forged bot commits are unverified (author id $author_id): the author id alone is spoofable, so deps-approve must keep requiring a verified commit or the T14 ruleset fallback."
fi
gh api -X DELETE "repos/$ORG/$SPIKE_A/git/refs/heads/dependabot/spike" >/dev/null
