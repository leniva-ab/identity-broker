# SP-6: A revoked installation token stops working

Date: 2026-12-13.

## Setup

Laptop broker (RUNBOOK), role reader on leniva-ab/ibroker-spike-a. The deadline for the token to die after revoke is 30 s.

## Calls and results

| Call | Result |
|---|---|
| mint reader | 200 |
| GET /installation/repositories | 200 |
| DELETE /installation/token | 204 |
| poll GET /installation/repositories until 401 (30 s deadline) | 401 after 272 ms |

## Verdict

PASS

## Consequence for the spec

Revoke is effective in 272 ms; the broker's revoke-on-audit-failure path (§9) holds.
