#!/usr/bin/env bash
# SP-free (AUTOMATED): private-repository gaps on GitHub Free, and the R1 deny evidence from the broker.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

sp_begin free "GitHub Free gaps on the private repositories, and the fail-closed ref rule" \
  "Part 1: read-only gh calls on the four private repositories. Part 2: fake-OIDC mints against the laptop broker (no App needed: the policy check runs before the registration check). Set SPIKE_OFFLINE=1 to skip part 1."
priv=(identity-broker-policy org-config identity-broker-deploy platform-manifest)
for r in "${priv[@]}"; do
  if [ "${SPIKE_OFFLINE:-}" = 1 ]; then sp_row "gh api repos/$ORG/$r/rulesets" "skipped (offline)"; continue; fi
  # Only the HTTP status line is recorded: the response bodies of private repositories stay out of the file.
  for ep in rulesets environments; do
    st=$({ gh api -i "repos/$ORG/$r/$ep" 2>&1 || true; } | head -1 | tr -d '\r')
    sp_row "gh api repos/$ORG/$r/$ep" "${st:-no answer}"
  done
done

# R1 evidence. The audit's matcher tells the ref rule from every other mismatch (they share the
# NO_MATCHING_RULE code), and the paired call that reaches the registration check proves the rest
# of the claims are fine.
matcher_of() { audit "$1" | jq -r '.Matcher // "none"'; }
ok=1
for prot in false true; do
  cf=$(claims pr-author | jq -c --argjson p "$prot" '.ref_protected = $p')
  mint pr-author <(echo "$cf") >/dev/null || true
  aid=$(jq -r .audit_id <<<"$BODY")
  m=$(matcher_of "$aid")
  sp_row "mint pr-author, ref_protected: $prot" "$STATUS $(jq -r .reason <<<"$BODY"), matcher $m"
  status=$STATUS
  if [ "$status" = 200 ]; then revoke >/dev/null; fi
  case $prot in
    false) [ "$status" = 403 ] && [ "$m" = protected_ref ] || ok=0 ;;
    true) [ "$status" = 403 ] && [ "$m" = registration ] || [ "$status" = 200 ] || ok=0 ;;
  esac
done
if [ "$ok" = 1 ] && [ "${SPIKE_OFFLINE:-}" = 1 ]; then
  sp_end PARTIAL "Offline: the ref rule denies on its own matcher (part 2). Part 1 (the private-repository responses) was skipped."
elif [ "$ok" = 1 ]; then
  sp_end PASS "An unprotected ref is denied at the protected_ref matcher while the same claims on a protected ref pass the policy: write roles fail closed without protection (R1, §9.1)."
else
  sp_end FAIL "The ref rule did not deny on its own matcher; R1's fail-closed guard is not proven."
fi
