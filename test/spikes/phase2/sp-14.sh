#!/usr/bin/env bash
# SP-14 (with owner, separate cmux terminal; App org-admin on selected repos): the App creates and deletes a repository.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need_role org-admin
name=ibroker-sp14-$(date -u +%Y%m%d%H%M)
sp_begin 14 "org-admin (selected repositories) creates and deletes a repository" \
  "Role org-admin installed on selected repositories of $ORG. mint org-admin with administration: write; the App creates $name and deletes it."
req=$(jq -n --arg a "$SPIKE_A" '{repositories: [$a], permissions: {administration: "write"}}')
mint org-admin <(claims org-admin) <(echo "$req") >/dev/null || { sp_row "mint org-admin" "denied: $BODY"; sp_end FAIL "No token."; exit 1; }
sp_row "mint org-admin (administration: write)" "200"
gh_call POST "/orgs/$ORG/repos" "$(jq -n --arg n "$name" '{name: $n, visibility: "private", auto_init: true}')"
created=$STATUS
sp_row "POST /orgs/$ORG/repos $name" "$created $(jq -c '.message // empty' <<<"$BODY")"
listed=no deleted=skipped
if [ "$created" = 201 ]; then
  # The token is limited to $SPIKE_A and lists only it, so the listing comes from the owner session.
  inst=$(gh api "orgs/$ORG/installations" --jq '.installations[] | select(.app_slug == "'"$ORG"'-org-admin") | .id')
  [ -n "$inst" ] || die "installation of $ORG-org-admin not found"
  # user/installations needs the read:user scope; without it the listing is unknown, not a failure.
  if names=$(gh api "user/installations/$inst/repositories" --paginate --jq '.repositories[].name' 2>/dev/null); then
    if grep -qx "$name" <<<"$names"; then listed=yes; fi
  else
    listed="unknown (owner gh lacks read:user)"
  fi
  sp_row "new repository in the installation's repositories (owner session)" "$listed"
  revoke >/dev/null
  req=$(jq -n --arg n "$name" '{repositories: [$n], permissions: {administration: "write"}}')
  if mint org-admin <(claims org-admin) <(echo "$req") >/dev/null; then
    sp_row "mint org-admin on $name" "200"
    gh_call DELETE "/repos/$ORG/$name"
    deleted=$STATUS
  else
    sp_row "mint org-admin on $name" "$STATUS $(jq -r '.reason // empty' <<<"$BODY")"
    deleted=$STATUS
  fi
  sp_row "DELETE /repos/$ORG/$name" "$deleted"
  if [ "$deleted" != 204 ]; then echo "OWNER: delete $ORG/$name by hand (N7)." >&2; fi
fi
revoke >/dev/null
if [ "$created" = 201 ] && [ "$deleted" = 204 ]; then
  sp_end PASS "An App on selected repositories creates and deletes repositories (listed in the installation: $listed); org-config can seed new repositories with this role."
else
  sp_end FAIL "The App could not create or delete a repository (create $created, delete $deleted); org-config creates repositories through the owner's session instead, and the seed role needs a different permission set."
fi
