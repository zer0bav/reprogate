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

# RG_BENCH_WORKTREE=<checkout> make bench  (e.g. a curl worktree under $RG_REPO_CACHE)
bench:
	$(LOCK) cargo bench -p indexer

lint:
	$(ENV) buf lint
	$(LOCK) cargo clippy --workspace --all-targets -- -D warnings
	$(LOCK) go vet ./...

# Synthetic slop report against curl 8.11.0 (first run clones curl, ~100 s).
DEMO_COMMIT ?= b1ef0e1a01c0bb6ee5367bd9c186a603bde3615a
m1-demo: build
	$(ENV) ./bin/reprogate triage examples/reports/slop-demo.md --pretty \
		--repo https://github.com/curl/curl --commit $(DEMO_COMMIT) \
		--engine-bin $$CARGO_TARGET_DIR/release/reprogate-engine

bench-run: build
	$(ENV) go run ./bench/cmd/run --bin ./bin/reprogate --engine-bin $$CARGO_TARGET_DIR/release/reprogate-engine

clean:
	rm -rf bin gen
