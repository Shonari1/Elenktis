SHELL := /bin/bash
GO ?= go
GOFMT ?= gofmt
BIN_DIR := bin
CLI_BIN := $(BIN_DIR)/elen

.PHONY: all build test test-race fmt fmt-check vet lint boundary-check check clean

all: check

build:
	@mkdir -p $(BIN_DIR)
	$(GO) build -o $(CLI_BIN) ./cmd/elen

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

fmt:
	$(GOFMT) -w cmd compiler internal proxy runtime stdlib tests tools vm

fmt-check:
	@unformatted=$$($(GOFMT) -l cmd compiler internal proxy runtime stdlib tests tools vm); \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

vet:
	$(GO) vet ./...

boundary-check:
	$(GO) test ./tests/integration -run TestPackageDependencyBoundaries

lint: fmt-check vet boundary-check

check: lint test-race build

clean:
	rm -rf $(BIN_DIR) build
