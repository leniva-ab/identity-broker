# SP-free: GitHub Free gaps on the private repositories, and the fail-closed ref rule

Date: 2026-12-13.

## Setup

Part 1: read-only gh calls on the four private repositories. Part 2: fake-OIDC mints against the laptop broker (no App needed: the policy check runs before the registration check). Set SPIKE_OFFLINE=1 to skip part 1.

## Calls and results

| Call | Result |
|---|---|
| gh api repos/leniva-ab/identity-broker-policy/rulesets | HTTP/2.0 403 Forbidden |
| gh api repos/leniva-ab/identity-broker-policy/environments | HTTP/2.0 200 OK |
| gh api repos/leniva-ab/org-config/rulesets | HTTP/2.0 403 Forbidden |
| gh api repos/leniva-ab/org-config/environments | HTTP/2.0 200 OK |
| gh api repos/leniva-ab/identity-broker-deploy/rulesets | HTTP/2.0 403 Forbidden |
| gh api repos/leniva-ab/identity-broker-deploy/environments | HTTP/2.0 200 OK |
| gh api repos/leniva-ab/platform-manifest/rulesets | HTTP/2.0 403 Forbidden |
| gh api repos/leniva-ab/platform-manifest/environments | HTTP/2.0 200 OK |
| mint pr-author, ref_protected: false | 403 NO_MATCHING_RULE, matcher protected_ref |
| mint pr-author, ref_protected: true | 403 NO_MATCHING_RULE, matcher registration |

## Verdict

PASS

## Consequence for the spec

An unprotected ref is denied at the protected_ref matcher while the same claims on a protected ref pass the policy: write roles fail closed without protection (R1, §9.1).
