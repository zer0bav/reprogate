# Goal B: Rust core (extractor, text features, indexer, classifier, engine)

**Objective:** T1 source grounding and T0/T2 text signals as one Rust gRPC engine, fast enough to sit inline.

**Owns:** `crates/*`, `Cargo.toml`. **Contracts:** `proto/reprogate/v1/services.proto` (Extractor, TextFeatures,
Indexer, Classifier). Rust codegen via tonic-build in `crates/common/build.rs`.

## Deliverables
- `extractor`: file paths, `symbol()` / `struct x` / `#define` mentions, `file:line` and "line N of file",
  versions, CVE/CWE ids, fenced code blocks (PoC candidates), claimed signatures. Byte spans for each.
  Input cap (e.g. 512 KiB) with `truncated` flag. Rust `regex` only (linear time).
- `text-features` (in extractor or common): 64-bit simhash; T0 slop rules (generic LLM phrasing, missing
  repro steps, "hypothetical" PoCs, mismatched CWE vs. claim, impossible line numbers...). Each rule = weight + span.
- `indexer`: tree-sitter for C, C++, Go, Rust, Python, JS. Per (repo_key, commit): file set, symbols with
  kind/file/line/signature, line counts. On-disk cache (bincode) under `$RG_INDEX_CACHE`. Lookup:
  exact → case-insensitive → fuzzy (edit distance) candidates. Line claims checked against the file's line
  count and content. **Path safety:** reject absolute paths and `..`, canonicalize inside the worktree root,
  never follow symlinks out (status REJECTED).
- `classifier`: heuristic-v1 feature scorer (grounding ratio, rule hits, code-block presence, length...)
  → slop probability. `ort` ONNX path behind cargo feature `onnx` (off by default). Embed returns
  unimplemented until M5.
- `engine`: `reprogate-engine --uds <path>` or `--listen <addr>`, serves all four services.

## Acceptance (all must exit 0)
```
source scripts/env.sh
scripts/locked cargo clippy --workspace -- -D warnings
scripts/locked cargo test --workspace
scripts/locked cargo bench -p indexer -p extractor   # against a curl checkout in $RG_REPO_CACHE
```
Tests must cover: path traversal + symlink escape rejected; 1 MiB pathological input finishes < 50 ms;
known curl symbol found, invented symbol NOT_FOUND with candidates; wrong line → MISMATCH.

## Perf targets (measure and write in status/B.md)
- warm-index Lookup p95 < 10 ms (aim < 1 ms); BatchVerify of 30 refs p95 < 20 ms
- Extract p95 < 5 ms per typical report; simhash < 1 ms
- cold index build time for curl (report it, no target)

## Head start (lead, 2026-12-05, not compiled yet)
`crates/extractor` is written: `extract()` (files, file:line, "line N of", inline-code symbols and
signatures, prose calls, struct names, CVE/CWE/version, fenced blocks, ASan frames inside blocks),
`simhash()`, `slop_rules()` (9 weighted rules + no_repro_steps), with unit tests. First job:
`scripts/locked cargo test -p extractor` and fix whatever fails, then wire it into the engine
over gRPC. Note the symbol policy: prose + inline code only, never PoC blocks; libc stoplist.
