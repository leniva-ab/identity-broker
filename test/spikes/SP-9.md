# SP-9: Manifest conversion accepted by the broker; metadata: read in the conversion

Date: 2026-12-13.

## Setup

Role reader onboarded through the laptop broker with an owner click (lib.sh onboard reader).

## Calls and results

| Call | Result |
|---|---|
| audit: callback record | {"decision":"allow","reason":"","app_id":6202273,"owner_id":152985083} |
| audit: ONBOARDING_MISMATCH records | 0 |
| owner.id | 152985083 (expected 152985083) |
| metadata: read in the conversion | present (the manifest asks for it and the comparison passed) |

## Verdict

PASS

## Consequence for the spec

GitHub's conversion matches the manifest, including metadata: read; no manifest or comparison change needed (ledger T13 note).
