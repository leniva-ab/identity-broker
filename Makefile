SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
GOVULNCHECK_VERSION := v1.11.0
VERSION ?= dev

.PHONY: test-sh lint-sh build release-build release-test lint test action-test e2e-inprocess e2e flows test-emulators-gcp test-emulators-aws aws-emulator-pin iac-lint iac-test iac-emulator-aws

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/ibroker ./cmd/ibroker

# VERSION is the semver without the tag's v. Asset names are ibroker_<VERSION>_<os>_<arch>.
DIST ?= bin/dist
RELEASE_TARGETS := linux_amd64 linux_arm64 darwin_amd64 darwin_arm64

release-build:
	mkdir -p "$(DIST)"
	find "$(DIST)" -maxdepth 1 -type f \( -name 'ibroker_*' -o -name SHA256SUMS \) -delete
	@for t in $(RELEASE_TARGETS); do \
	  CGO_ENABLED=0 GOOS=$${t%_*} GOARCH=$${t#*_} go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" \
	    -o "$(DIST)/ibroker_$(VERSION)_$$t" ./cmd/ibroker || exit 1; \
	done
	cd "$(DIST)" && { if command -v sha256sum >/dev/null; then sha256sum ibroker_*; else shasum -a 256 ibroker_*; fi; } > SHA256SUMS

release-test:
	test/release/release_build_test.sh

lint-sh:
	shellcheck -x -P SCRIPTDIR test/spikes/phase2/*.sh test/spikes/phase3/*.sh

test-sh:
	test/spikes/phase3/sp-19_test.sh

lint: lint-sh
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	go vet -tags e2e ./test/e2e/...
	go vet -tags emulator ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/*.yml templates/identity-broker-policy/.github/workflows/*.yml

test: action-test release-test test-sh
	go test -race ./...

action-test:
	node --test action/test/*.test.js site/test/*.test.js

e2e-inprocess:
	go test ./test/e2e/... -run . -count=1 -json | go run ./test/e2e/cmd/results -o bin/contract-results.json

# Compose end-to-end suite: builds the image, starts the stack per cloud variant, runs the tests
# from the host and always tears the stack down. E2E_VARIANTS picks the variants (aws, gcp).
E2E_VARIANTS ?= aws gcp

e2e:
	COMPOSE="$(COMPOSE)" test/with-buildx.sh test/e2e/compose/run.sh $(E2E_VARIANTS)

flows:
	go run ./cmd/ibroker flows lint docs/flows

COMPOSE ?= docker-compose
FIRESTORE_PORT ?= 8080

# Starts the Firestore emulator and waits for its healthcheck (compose polls it), runs the
# emulator-tagged tests, and always tears the emulator down. Needs a running container engine.
test-emulators-gcp:
	@status=0; $(COMPOSE) up -d --wait --wait-timeout 180 firestore || status=$$?; \
	if [ $$status -eq 0 ]; then FIRESTORE_EMULATOR_HOST=127.0.0.1:$(FIRESTORE_PORT) go test -tags emulator -count=1 ./internal/store/firestore/... ./internal/gcpfake/... || status=$$?; fi; \
	$(COMPOSE) down -v; exit $$status

AWS_EMULATOR_PORT ?= 9297

# Builds and starts the AWS emulator, then runs the emulator-tagged tests with dummy random
# credentials, no shared AWS config and the emulator's CA; it always tears the emulator down.
# The SDK clients also get an explicit emulator endpoint, so nothing here can reach real AWS.
test-emulators-aws:
	@status=0; { test/with-buildx.sh $(COMPOSE) --profile aws up -d --build --wait --wait-timeout 300 aws && mkdir -p bin && \
	$(COMPOSE) cp aws:/home/emulator/.aws/emulator/$(AWS_EMULATOR_PORT)/ca.pem bin/aws-emulator-ca.pem && \
	env -u AWS_PROFILE -u AWS_SESSION_TOKEN $$(env | cut -d= -f1 | grep '^AWS_ENDPOINT_URL' | sed 's/^/-u /') AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
	  AWS_ACCESS_KEY_ID="$$(openssl rand -hex 10)" AWS_SECRET_ACCESS_KEY="$$(openssl rand -hex 20)" \
	  AWS_CA_BUNDLE="$(CURDIR)/bin/aws-emulator-ca.pem" IBROKER_TEST_AWS_ENDPOINT=https://127.0.0.1:$(AWS_EMULATOR_PORT) \
	  go test -race -tags emulator -count=1 ./internal/store/dynamodb/... ./internal/custody/awskms/... ./internal/secrets/awssm/... ./internal/audit/aws/...; } || status=$$?; \
	$(COMPOSE) --profile aws down -v; exit $$status

# Rewrites the checksum pins in the AWS emulator Dockerfile to the current LTS/latest RPMs.
# Upstream has no versioned URL and releases about daily, so the pin goes stale; run this to bump.
aws-emulator-pin:
	test/emulators/aws/pin.sh

TOFU ?= tofu
TERRAFORM ?= terraform
IAC_MODULES := deploy/opentofu/modules/gcp deploy/opentofu/modules/aws
IAC_DIRS := $(IAC_MODULES) deploy/opentofu/test/aws-emulator

# Terraform is a compatibility check only (R7): it runs in a temporary copy without the OpenTofu
# lock files, so it never rewrites the committed ones.
iac-lint:
	$(TOFU) fmt -check -recursive deploy/opentofu
	@for d in $(IAC_DIRS); do $(TOFU) -chdir=$$d init -backend=false -input=false >/dev/null || exit 1; $(TOFU) -chdir=$$d validate || exit 1; done
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; cp -R deploy "$$tmp/"; \
	find "$$tmp" \( -name .terraform -o -name .terraform.lock.hcl \) -prune -exec rm -rf {} +; \
	for d in $(IAC_DIRS); do $(TERRAFORM) -chdir="$$tmp/$$d" init -backend=false -input=false >/dev/null || exit 1; $(TERRAFORM) -chdir="$$tmp/$$d" validate || exit 1; done

iac-test:
	@for d in $(IAC_MODULES); do $(TOFU) -chdir=$$d init -backend=false -input=false >/dev/null || exit 1; $(TOFU) -chdir=$$d test || exit 1; done
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; cp -R deploy "$$tmp/"; \
	find "$$tmp" \( -name .terraform -o -name .terraform.lock.hcl \) -prune -exec rm -rf {} +; \
	for d in $(IAC_MODULES); do $(TERRAFORM) -chdir="$$tmp/$$d" init -backend=false -input=false >/dev/null || exit 1; $(TERRAFORM) -chdir="$$tmp/$$d" test || exit 1; done

# Applies modules/aws (compute off) to the local AWS emulator and requires a second plan with no changes.
iac-emulator-aws:
	COMPOSE="$(COMPOSE)" TOFU="$(TOFU)" deploy/opentofu/test/aws-emulator/run.sh
