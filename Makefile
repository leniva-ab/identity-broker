SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
GOVULNCHECK_VERSION := v1.11.0
VERSION ?= dev

.PHONY: build lint test action-test e2e-inprocess e2e flows test-emulators-gcp

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/ibroker ./cmd/ibroker

lint:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

test: action-test
	go test -race ./...

action-test:
	node --test action/test/*.test.js

e2e-inprocess:
	go test ./test/e2e/... -run . -count=1 -json | go run ./test/e2e/cmd/results -o bin/contract-results.json

e2e:
	@echo "not yet implemented"; exit 1

flows:
	go run ./cmd/ibroker flows lint docs/flows

COMPOSE ?= docker-compose
FIRESTORE_PORT ?= 8080

# Starts the Firestore emulator and waits for its healthcheck (compose polls it), runs the
# emulator-tagged tests, and always tears the emulator down. Needs a running container engine.
test-emulators-gcp:
	$(COMPOSE) up -d --wait --wait-timeout 180 firestore
	@status=0; FIRESTORE_EMULATOR_HOST=127.0.0.1:$(FIRESTORE_PORT) go test -tags emulator -count=1 ./internal/store/firestore/... || status=$$?; \
	$(COMPOSE) down; exit $$status
