# SP-5: An App deletes itself with DELETE /app

Date: 2026-12-13.

## Setup

appprobe (R5) makes a throwaway App through the manifest flow on 127.0.0.1:8090 and keeps its key in memory only. It is not a broker role.

## Calls and results

| Call | Result |
|---|---|
| manifest conversion | App 6202669 (ibroker-sp5-probe-20261213) created |
| GET /app with the App JWT before the delete (control) | 200 |
| DELETE /app with the App JWT | 404 |

## Verdict

FAIL

## Consequence for the spec

DELETE /app with the App's own JWT answers 404 while GET /app answers 200: GitHub has no API for deleting an App. Every App deletion in §5 (IMPORT_FAILED cleanup, the old App after a rotation) stays a manual admin step in the browser, and test Apps are deleted by the owner (N1). The probe App ibroker-sp5-probe-20261213 is left for the owner to delete.
