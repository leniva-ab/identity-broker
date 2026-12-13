# SP-8: OIDC claims of a reusable workflow (ref_protected, job_workflow_ref, job_workflow_sha, runner_environment)

Date: not run yet.

Kind: (AUTOMATED)

## Setup

Workflow call-claims.yml in leniva-ab/ibroker-spike-a calls leniva-ab/ibroker-spike-b/.github/workflows/claims.yml@main. Run by workflow_dispatch on main (protected by a ruleset) and on sp8-unprotected. The job prints decoded claims, never the token. Needs `lib.sh repos` first.

## Calls and results

| Call | Result |
|---|---|
| (not run) | |

## Verdict

NOT RUN

## Consequence for the spec

Open until `test/spikes/phase2/sp-8.sh` has run; the script overwrites this file.
