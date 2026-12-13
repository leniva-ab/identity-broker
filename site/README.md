# Flow player

A static, dependency-free player for the flows in `docs/flows`. It fetches
`docs/flows/index.json`, `nodes.json` and each flow file, so serve the repository root:

```sh
python3 -m http.server
# open http://localhost:8000/site/
```

Controls: play, pause, step and speed, and a GCP/AWS switch. Space plays or pauses; the arrow
keys step. If a file cannot be fetched the page shows the error instead of a blank diagram.

The diagrams are data. Edit `docs/flows/*.json`, then run `make flows` (lint: known nodes, test
IDs from SPEC §17.2, trace keys from `internal/trace`). Layout coordinates and icons per node
live in the `LAYOUT` table in `index.html`.

## Contract results

The player colours each step by the end-to-end results. It reads `bin/contract-results.json`
(`make e2e-inprocess`) and `bin/contract-results-compose.json` (`make e2e`), merges every file
that exists, and shows a chip on the step panel: pass, fail, or no result. A step is fail if any
of its tests fails, and pass only if every one of its tests (its `guard.tests`, plus the flow's
`flow-<id>` result when it names a port call) has a result and all pass. A drill step reads the
result of its scene, `flow-<id>-scene-<n>`. Missing files are not an error; the header then reads
"No results loaded". `?results=<relative path>` replaces the file list with one file.

The logic lives in `results.mjs`; `make action-test` runs `site/test/*.test.js`.
