# identity-broker

Gives CI jobs short-lived, narrowly scoped GitHub App tokens in exchange for their own OIDC identity, under central policy. Creates the organization's GitHub Apps and keeps their private keys only in a cloud KMS. Runs on GCP or AWS.

**Status:** Phase 1 (local build) complete: the broker, fakes, emulator adapters and end-to-end suites run locally. Nothing is deployed and no real GitHub or cloud is used yet.

## Read in order

1. [docs/SPEC.md](docs/SPEC.md): purpose, requirements, tests, milestones.
2. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, sequences, cloud mapping.
3. [docs/SECURITY.md](docs/SECURITY.md): credentials, trust boundaries, threats.

## Build, test and run locally

Tools are pinned in `mise.toml` (Go, OpenTofu, Node, docker-cli, docker-compose). Run everything through mise:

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

```sh
mise x -- make test-emulators-gcp  # Firestore emulator + GCP fakes, contract tests
mise x -- make test-emulators-aws  # builds aws/aws-emulator from its pinned RPM, contract tests
mise x -- make e2e                 # compose end-to-end, both variants (E2E_VARIANTS="gcp" for one)
```

Each target starts its containers, runs the tests and always tears the stack down. `make e2e` writes
`bin/contract-results-compose.json`. The AWS targets only talk to the local emulator, with dummy
credentials generated per run; never point them at a real AWS account.

### Flow player

The player is static. Serve the repository root and open `/site/`:

```sh
python3 -m http.server
# http://localhost:8000/site/
```

See [site/README.md](site/README.md).
