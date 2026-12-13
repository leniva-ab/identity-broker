# SP-7: tofu init pulls the pinned github provider from registry.opentofu.org

Date: 2026-12-13.

## Setup

A copy of the org-config checkout in a scratch directory, `tofu init -backend=false` (no state, no credentials).

## Calls and results

| Call | Result |
|---|---|
| tofu init -backend=false | exit 0 |
| provider directory | registry.opentofu.org/integrations/github/6.13.0 |
| init output mentions the provider | Reusing previous version of integrations/github from the dependency lock file |

## Verdict

PASS

## Consequence for the spec

OpenTofu resolves the pinned provider from its own registry; the CI jobs of org-config can init without Terraform's registry.
