GOVULNCHECK_VERSION := v1.11.0
VERSION ?= dev

.PHONY: build lint test e2e-inprocess e2e flows

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/ibroker ./cmd/ibroker

lint:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

test:
	go test -race ./...

e2e-inprocess:
	@echo "not yet implemented"; exit 1

e2e:
	@echo "not yet implemented"; exit 1

flows:
	@echo "not yet implemented"; exit 1
