# All targets build on disk (~/.cache/claude-build/reprogate), never /tmp.
# Heavy targets go through scripts/locked (one build at a time, 6 GB RAM cap).
SHELL := /bin/bash
ENV   := source scripts/env.sh &&
LOCK  := scripts/locked

.PHONY: proto build build-go build-rust test test-go test-rust bench lint m1-demo bench-run clean

proto:
	$(ENV) buf lint && buf generate

build: build-rust build-go

build-rust:
	$(LOCK) cargo build --release -p engine

build-go:
	$(LOCK) go build -o bin/reprogate ./cmd/reprogate

test: test-rust test-go

test-rust:
	$(LOCK) cargo test --workspace

test-go:
	$(LOCK) go test -race ./...

bench:
	$(LOCK) cargo bench -p indexer -p extractor

lint:
	$(ENV) buf lint
	$(LOCK) cargo clippy --workspace -- -D warnings
	$(LOCK) go vet ./...

m1-demo: build
	./bin/reprogate triage bench/data/curl-slop-001.md --repo https://github.com/curl/curl --commit $${COMMIT:?set COMMIT}

bench-run: build
	$(ENV) go run ./bench/cmd/run

clean:
	rm -rf bin gen
