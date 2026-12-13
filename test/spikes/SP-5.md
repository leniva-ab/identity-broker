# SP-5: An App deletes itself with DELETE /app

Date: not run yet.

Kind: (with owner, separate cmux terminal; throwaway App via appprobe)

## Setup

appprobe (R5) makes a throwaway App through the manifest flow on 127.0.0.1:8090 and keeps its key in memory only. It is not a broker role.

## Calls and results

| Call | Result |
|---|---|
| (not run) | |

## Verdict

NOT RUN

## Consequence for the spec

Open until `test/spikes/phase2/sp-5.sh` has run; the script overwrites this file.
