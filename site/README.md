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
