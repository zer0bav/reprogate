# ReproGate

Fast, provider-agnostic triage and sandboxed reproduction of vulnerability reports.
A spam filter for security reports that doesn't guess: it checks every claim against the real source code,
runs the PoC in an isolated sandbox, and returns a verdict with evidence. A human always confirms.

> **Status: M1 working, not yet meeting its accuracy target.** `reprogate triage` runs T0–T2 locally
> against a real checkout. Every number below comes from `bench/` or `cargo bench`; nothing else is claimed.

## Pipeline
T0 rules + dedup → T1 source grounding (tree-sitter index at the commit) → T2 small local models →
T3 optional LLM (no tools) → T4 sandbox repro → verdict
(`reproduced | plausible | unfounded | hallucinated | duplicate | out_of_scope | needs_human`).
A goal-driven **TriageAgent** runs the tiers cheapest-first and stops as soon as it is confident.
See [docs/architecture.md](docs/architecture.md) and [docs/agents/product-agents.md](docs/agents/product-agents.md).

## Layout
```
proto/          protobuf contracts (buf)
crates/         Rust: common, extractor, indexer, classifier, engine
pkg/agent       Go goal-driven agent runtime
services/       Go: gateway, intake, repo-cache, llm-router, sandbox, verdict, notifier
cmd/reprogate   CLI + all-in-one binary
bench/          labeled dataset + runner
ml/             training only (Python) → ONNX
deploy/         docker-compose
docs/           architecture, threat model, agent goals and status
```

## Roadmap
| Milestone | Scope |
|---|---|
| M1 | `reprogate triage` runs T0–T2 locally → JSON verdict + latency |
| M2 | sandbox reproduces ≥ 3 real disclosed C bugs (ASan) |
| M3 | benchmark ≥ 40 labeled reports, honest numbers here |
| M4 | GitHub App comments on a PVR advisory; `docker compose up` full stack |
| M5 | small slop classifier trained and served; with/without LLM comparison |

## Quickstart
```
source scripts/env.sh
make build                 # Rust engine (release) + Go CLI
make m1-demo               # synthetic slop report vs curl 8.11.0 -> JSON verdict + evidence
./bin/reprogate triage report.md --repo https://github.com/curl/curl --commit <sha> --pretty
```

## Measured numbers
Machine: 8 cores, shared and under load (load avg ~8), 2 build/index threads. 2026-12-05.

**Accuracy, M1 seed bench (17 public curl reports: 10 AI slop per curl's maintainer, 7 real CVEs).**
Too small to generalize. The M3 target is 40+ reports.

| metric | result | MVP target |
|---|---|---|
| valid reports wrongly flagged as slop | **0 / 7 (0 %)** | ≤ 5 % |
| slop caught (unfounded / hallucinated / duplicate) | **5 / 10 (50 %)** | ≥ 80 % (not met) |
| slop sent to a human (needs_human) | 3 / 10 | n/a |
| slop missed (verdict plausible) | 2 / 10 | n/a |

What this shows:
- T0–T2 reliably catch slop that cites code which does not exist: invented functions, files, and line
  numbers past the end of the file.
- Slop that quotes real code correctly but claims a bug that isn't there ("real code, no bug") is not
  caught without reasoning (T3) or reproduction (T4). Both arrive in M2.
- Full table: `make bench-run` (writes `bench/out/<date>.md`).

**Latency** (curl, 4009 files / 14.5 k symbols)

| step | p50 | p95 | source |
|---|---|---|---|
| symbol lookup, found | 0.17 µs | 0.28 µs | `cargo bench -p indexer` |
| symbol lookup, not found + nearest candidates | 156 µs | 170 µs | 〃 |
| line check (reads the file) | 11 µs | 12 µs | 〃 |
| 30-reference batch (10 invented) | 2.0 ms | 2.5 ms | 〃 |
| extract references from a report | 20 µs | 22 µs | 〃 |
| index load from disk cache | 12.8 ms | 15.7 ms | 〃 |
| cold index build, curl | 1.1 s | n/a | 〃 |
| CLI T0 / T1 / T2 per report (warm cache) | 10 / 56 / 5 ms | 14 / 73 / 6 ms | bench runner |
| CLI total per report (warm cache) | 72 ms | 89 ms | 〃 |
| cold clone of curl (blobless) | 95–129 s | n/a | separate, never mixed into tier latency |

The CLI spawns a fresh engine per report. T1 therefore includes loading the index from disk (13–40 ms)
and gRPC connection setup; resolving the references themselves takes about 2 ms. A long-running
engine (M4) removes the per-process load.

## License

Apache-2.0, see [LICENSE](LICENSE). The benchmark report texts in `bench/data/reports/` are third-party
content from publicly disclosed curl HackerOne reports; see [ATTRIBUTION.md](bench/data/reports/ATTRIBUTION.md).
