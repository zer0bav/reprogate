# ReproGate architecture

A spam filter for vulnerability reports that doesn't guess: every claim is checked against the real source,
PoCs run in a sandbox, and the verdict carries evidence. A human always confirms.

## Principles
1. **Speed first:** tiered, cheapest check first; most slop dies in T0/T1 without any LLM.
2. **Provider-agnostic:** LLMs are optional plugins; zero-LLM mode must give useful verdicts.
3. **Hostile input:** report text and PoCs are attacker-controlled (prompt injection, sandbox escape).
4. **Self-hostable:** `docker compose up`, or the all-in-one `reprogate` binary.

## Components
```
            webhooks / IMAP / JSON / CLI
                       │
                 gateway ─► intake ──(NATS JetStream: report.received)──┐
                                                                        ▼
                                                         ┌──── TriageAgent (Go, pkg/agent) ────┐
                                                         │ goal: confident verdict, min cost   │
  repo-cache (Go) ◄── checkout(repo, commit) ────────────┤ planner: cheapest-first (M1)        │
     bare mirrors + worktrees                            │ tools:                              │
                                                         │  t0_dedup, t0_rules  ─┐             │
  engine (Rust, one gRPC endpoint) ◄─────────────────────┤  t1_grounding        ─┼─► engine    │
     extractor · text-features · indexer · classifier    │  t2_classifier       ─┘             │
                                                         │  t3_llm      ─► llm-router (M2+)    │
                                                         │  t4_sandbox  ─► sandbox + ReproAgent│
                                                         └──────────────┬──────────────────────┘
                                                                        ▼
                                              verdict fusion ─► CriticAgent (M3) ─► notifier / web
                                                    │
                                       Postgres (reports, verdicts, signals) · MinIO (evidence)
```

| Path | Lang | Role | Milestone |
|---|---|---|---|
| `proto/reprogate/v1` | protobuf | contracts: Report, Signal, Reference, Verdict, AgentTrace, services | M1 |
| `crates/extractor` | Rust | references, code blocks, simhash, T0 slop rules | M1 |
| `crates/indexer` | Rust | tree-sitter symbol/file index per (repo, commit), lookup < 10 ms | M1 |
| `crates/classifier` | Rust | heuristic scorer now, ONNX model later | M1 / M5 |
| `crates/engine` | Rust | one gRPC server for all the crates above (UDS or TCP) | M1 |
| `pkg/agent` | Go | goal-driven agent runtime (Goal, Budget, Tool, Planner, Trace) | M1 |
| `services/repo-cache` | Go | mirrors, worktrees, SSRF-safe URL validation | M1 |
| `services/verdict` | Go | log-odds fusion → kind + confidence | M1 |
| `cmd/reprogate` | Go | CLI + all-in-one | M1 |
| `services/sandbox` | Go | hardened Docker → gVisor → Firecracker | M2 |
| `services/llm-router` | Go | OpenAI-compatible/Anthropic/Gemini/Ollama/opencode | M2+ |
| `services/{gateway,intake,notifier}` | Go | ingress + egress | M4 |
| `bench/` | Go + data | labeled dataset + runner | M1 seed, M3 ≥ 40 |
| `ml/` | Python | training only → ONNX | M5 |

## Verdicts
`reproduced | plausible | unfounded | hallucinated | duplicate | out_of_scope | needs_human`, confidence 0..1,
per-signal evidence, `requires_human_confirmation = true` always.

## Performance targets (to be measured, never claimed)
- T0–T2 p95 < 150 ms on warm repo cache (cold clone reported separately)
- ≥ 50 reports/s per node through T0–T2
- sandbox warm-pool start < 300 ms

## All-in-one mode
`reprogate` spawns `reprogate-engine --uds <path>` as a child and talks gRPC over the socket;
repo-cache and verdict run in-process. A C-ABI build of the engine is a later option.

## Local environment
`source scripts/env.sh`; heavy commands through `scripts/locked`. All caches live in
`~/.cache/claude-build/reprogate/` (Go caches, cargo target, repo mirrors, index cache). Never in /tmp.
