# Status B: Rust core (done by the lead, 2026-12-05)

Acceptance:
- `cargo clippy --workspace --all-targets -D warnings`: clean.
- `cargo test --workspace`: 37 tests pass.
  - extractor 18, indexer 10 unit + 6 integration, classifier 2, engine 1.
  - Coverage includes: path traversal and symlink escape rejected; a known symbol is FOUND; an invented
    symbol is NOT_FOUND with candidates; a wrong line is a MISMATCH; a wrong parameter count is a
    MISMATCH; the cache round-trips; worktrees outside `--allow-root` are refused.
- `cargo bench -p indexer` (std harness, `RG_BENCH_WORKTREE` = curl 8.11.0 worktree): see the numbers
  in README.md.
  - Lookup p95 is 0.3 µs found and 170 µs not found (target < 10 ms).
  - 30-reference batch p95 is 1.8 ms (target < 20 ms).
  - Extract p95 is 22 µs (target < 5 ms).
- Go↔Rust: `internal/engineclient/grpc_test.go` runs the real engine binary over UDS.

Deviations from the goal file:
- tree-sitter is used for C only. Go, Rust, Python, JS and C++ definitions come from regexes; any
  identifier that occurs in the source still counts as FOUND. More grammars can go behind a feature
  later.
- The on-disk cache uses postcard. bincode 3.0.0 is an abandoned release.
- criterion is not used: it is a heavy build on this shared machine. The bench is a std-only
  `harness = false`.
- The classifier is heuristic-v1 and uses stylometric features only. It deliberately does not reuse
  T0/T1 evidence, which fusion already counts. Weights are uncalibrated. `onnx` is an empty feature
  until M5.

Changes driven by the bench:
- NOT_FOUND candidate search went from 2.5 ms to 156 µs. Changes: histogram lower-bound filter before
  the edit distance, a token inverted index, reused buffers, and a name index built lazily on the
  first miss.
- Extractor fix: the reporter's own artifacts (exploit.c, "the X define of the code"), system headers,
  and GitHub blob URLs (now extracted). A valid CVE report had been flagged because of its exploit.c.
