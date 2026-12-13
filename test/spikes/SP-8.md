# SP-8: OIDC claims of a reusable workflow (ref_protected, job_workflow_ref, job_workflow_sha, runner_environment)

Date: 2026-12-13.

## Setup

Workflow call-claims.yml in leniva-ab/ibroker-spike-a calls leniva-ab/ibroker-spike-b/.github/workflows/claims.yml@main. Run by workflow_dispatch on main (protected by a ruleset) and on sp8-unprotected. The job prints decoded claims, never the token. Needs `lib.sh repos` first.

## Calls and results

| Call | Result |
|---|---|
| run 49174807514 on main | CLAIM ref=refs/heads/main ref_protected=true job_workflow_ref=leniva-ab/ibroker-spike-b/.github/workflows/claims.yml@refs/heads/main job_workflow_sha=e253dc0b81aa024b1a0801eee97cf61266e1b288 runner_environment=github-hosted |
| run 49174843602 on sp8-unprotected | CLAIM ref=refs/heads/sp8-unprotected ref_protected=false job_workflow_ref=leniva-ab/ibroker-spike-b/.github/workflows/claims.yml@refs/heads/main job_workflow_sha=e253dc0b81aa024b1a0801eee97cf61266e1b288 runner_environment=github-hosted |

## Verdict

PASS

## Consequence for the spec

ref_protected follows the ruleset and job_workflow_ref names the called workflow; the policy matchers of §7 are valid. See the table for job_workflow_sha and runner_environment.
