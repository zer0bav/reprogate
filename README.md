# ReproGate

Fast, provider-agnostic triage and sandboxed reproduction of vulnerability reports.
A spam filter for security reports that doesn't guess: it checks every claim against the real source code,
runs the PoC in an isolated sandbox, and returns a verdict with evidence. A human always confirms.

> **Status: scaffold.** Contracts (`proto/`), layout, agent design and goals are in place; nothing is
> implemented or measured yet. Every number in this README will come from `bench/`. No claims without one.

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

## Measured numbers
_None yet._
