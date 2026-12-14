# identity-broker

Gives CI jobs short-lived, narrowly scoped GitHub App tokens in exchange for their own OIDC identity, under central policy. Creates the organization's GitHub Apps and keeps their private keys only in a cloud KMS. Runs on GCP or AWS.

**Status:** Phase 2 (real GitHub, no cloud) content in place:
- First pre-release `v0.1.0-alpha.1`.
- All seven repositories from [SPEC §12](docs/SPEC.md) filled and green.
- `org-config` applied, with rulesets created but disabled.

Spikes SP-4..SP-17 ran against real GitHub on 2026-12-14 ([test/spikes/phase2/RUNBOOK.md](test/spikes/phase2/RUNBOOK.md)); results are in `test/spikes/SP-*.md`. SP-5 and SP-14 failed and change the spec. Nothing is deployed to a cloud.

## Read in order

1. [docs/SPEC.md](docs/SPEC.md): purpose, requirements, tests, milestones.
2. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, sequences, cloud mapping.
3. [docs/SECURITY.md](docs/SECURITY.md): credentials, trust boundaries, threats.
4. [docs/CONFIG.md](docs/CONFIG.md): every config key and environment variable.

## Build, test and run locally

Tools are pinned in `mise.toml` (Go, OpenTofu, Node, docker-cli, docker-compose, docker buildx). Run everything through mise:

```sh
mise install
mise x -- make build          # bin/ibroker
mise x -- make lint           # gofmt, go vet (incl. e2e and emulator tags), govulncheck
mise x -- make test           # Node action tests and go test -race ./...
mise x -- make flows          # lints docs/flows against SPEC 17.2 and internal/trace
mise x -- make e2e-inprocess  # A-01..A-33 in process; writes bin/contract-results.json
```

No test uses the network, real GitHub or real cloud accounts. Credentials and keys are generated at run time.

### Containers (emulator and compose suites)

These need a container engine. With Colima:

```sh
colima start
export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock
# if image pulls fail on a missing credential helper, use an empty Docker config:
export DOCKER_CONFIG="$(mktemp -d)"
```

The Dockerfile cross-compiles with `--platform=$BUILDPLATFORM`, which needs BuildKit, and the classic
builder cannot parse it. `docker buildx` is pinned in `mise.toml`. The targets that build images
(`e2e`, `test-emulators-aws`) run through `test/with-buildx.sh`, which links the mise-installed plugin into
`$DOCKER_CONFIG/cli-plugins` (a temporary Docker config when unset) and sets `DOCKER_BUILDKIT=1`. Your
`~/.docker` is never changed.

```sh
mise x -- make test-emulators-gcp  # Firestore emulator + GCP fakes, contract tests
mise x -- make test-emulators-aws  # builds aws/aws-emulator from its pinned RPM, contract tests
mise x -- make e2e                 # compose end-to-end, both variants (E2E_VARIANTS="gcp" for one)
```

Each target starts its containers, runs the tests and always tears the stack down. `make e2e` writes
`bin/contract-results-compose.json`. The AWS service sits behind the Compose profile `aws`, so the GCP
targets never build it. The AWS targets only talk to the local emulator, with dummy
credentials generated per run; never point them at a real AWS account.

AWS publishes the emulator only as `LTS/latest` (no versioned URL, no image) and releases about
daily, so `test/emulators/aws/Dockerfile` pins the RPM by SHA-256 per architecture and fails closed
when upstream moves. To bump the pin, run `mise x -- make aws-emulator-pin`: it downloads both RPMs,
prints the packaged version and rewrites the two `SHA_*` lines. Then re-run `make test-emulators-aws`
and `make e2e`, and commit the new pins. In CI the `e2e-aws` job may fail after an upstream release
until the pin is bumped; `e2e-gcp` does not depend on it.

### Running the broker on a laptop

`cloud: local` keeps keys, state and secrets in memory and writes each audit record as one JSON
line to stderr. It refuses to start unless `IBROKER_ALLOW_LOCAL=1` is set, and it prints a
warning on start. `mode: combined` (local cloud only) serves the exchange and onboarding routes
and the webhook endpoint from one process, so onboarding and token exchange share state:

```sh
IBROKER_ALLOW_LOCAL=1 IBROKER_CONFIG=config.yaml bin/ibroker serve
```

Everything vanishes on exit. Do not use it in production.

### Flow player

The player is static. Serve the repository root and open `/site/`:

```sh
python3 -m http.server
# http://localhost:8000/site/
```

See [site/README.md](site/README.md).

## Known limits

- The test fakes (`IBROKER_TEST_ONLY_GCP_FAKES`, `IBROKER_TEST_ONLY_AGENT_IDENTITY`, the in-memory custody of `cloud: local`) are compiled into the production image; they are refused at run time unless explicitly enabled. A build tag that leaves them out is not done yet.
