# SP-4: pr-author App approves a PR under a one-approval ruleset

Date: 2026-12-13.

## Setup

Laptop broker (RUNBOOK). Ruleset on leniva-ab/ibroker-spike-a requires 1 approving review. The owner's gh session opens the PR; the App token comes from `mint pr-author`.

## Calls and results

| Call | Result |
|---|---|
| open PR #1 in ibroker-spike-a as the owner | opened |
| mint pr-author (pull_requests: write) | 200 {"expires_at":"2026-12-13T23:55:43Z","repositories":["ibroker-spike-a"],"permissions":{"pull_requests":"write"},"policy_bundle":"sha256:513ea71bd0e0f280d2023e7cab59bdfbe7f4905484a0c257e0f4b643e07b43ea","audit_id":"86258c3aaa8016431a267a5d9b9d8e70"} |
| POST pulls/1/reviews event=APPROVE | 200 |
| DELETE /installation/token | 204 |
| gh pr view --json reviewDecision,mergeStateStatus | reviewDecision=APPROVED mergeStateStatus=UNSTABLE |

## Verdict

PASS

## Consequence for the spec

The pr-author App satisfies a one-approval rule, so §7A's approval path holds.
