#!/usr/bin/env bash
# SP-7 (AUTOMATED): tofu init of org-config pulls integrations/github 6.13.0 from registry.opentofu.org.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

need tofu
src=${SPIKE_ORG_CONFIG:-$ROOT/../org-config}
[ -f "$src/versions.tf" ] || die "org-config checkout not found at $src (set SPIKE_ORG_CONFIG)"
sp_begin 7 "tofu init pulls the pinned github provider from registry.opentofu.org" \
  "A copy of the org-config checkout in a scratch directory, \`tofu init -backend=false\` (no state, no credentials)."
work=$(mktemp -d)
# shellcheck disable=SC2016
SP_CLEANUP='rm -rf "$work"'
cp -R "$src/." "$work/"
rm -rf "$work/.terraform" "$work/.git"
rc=0
out=$(cd "$work" && tofu init -backend=false -input=false -no-color 2>&1) || rc=$?
sp_row "tofu init -backend=false" "exit $rc"
prov=$work/.terraform/providers/registry.opentofu.org/integrations/github
got=$(find "$prov" -mindepth 1 -maxdepth 1 -exec basename {} \; 2>/dev/null | head -1 || true)
sp_row "provider directory" "registry.opentofu.org/integrations/github/${got:-none}"
sp_row "init output mentions the provider" "$(grep -m1 'integrations/github' <<<"$out" | sed 's/^- *//' || true)"
if [ "$rc" = 0 ] && [ "$got" = 6.13.0 ]; then
  sp_end PASS "OpenTofu resolves the pinned provider from its own registry; the CI jobs of org-config can init without Terraform's registry."
else
  sp_end FAIL "tofu init did not install integrations/github 6.13.0 from registry.opentofu.org; org-config pins or CI need rework."
fi
