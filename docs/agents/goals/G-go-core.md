# Goal G: Go core (agent runtime, repo-cache, verdict, CLI)

**Objective:** `reprogate triage report.md --repo <url> --commit <sha>` runs T0–T2 locally through a
goal-driven TriageAgent and prints a JSON verdict with per-tier latency and the agent trace.

**Owns:** `pkg/agent`, `services/repo-cache`, `services/verdict`, `internal/engineclient`, `cmd/reprogate`,
`go.mod`. **Contracts:** `proto/` (generate with `make proto` into `gen/go`), design in
`docs/agents/product-agents.md`.

## Deliverables
- `pkg/agent`: `Agent.Run(ctx, goal) (State, Trace)` per the loop in product-agents.md; `CheapestFirstPlanner`;
  per-tool timeouts; budgets (steps, wall, cost); trace → proto conversion.
- TriageAgent tools: `t0_dedup` (simhash vs. local store; JSON file store in M1), `t0_rules`,
  `t1_grounding` (Extract → EnsureIndex → BatchVerify), `t2_classifier`; `t3_llm`, `t4_sandbox` registered, disabled.
- `services/verdict`: weighted log-odds fusion → VerdictKind + confidence + one-paragraph evidence summary.
  Rules: many NOT_FOUND refs → hallucinated; grounded but weak → unfounded/needs_human; grounded +
  crash-y PoC → plausible. Golden-file tests.
- `services/repo-cache`: bare mirror in `$RG_REPO_CACHE`, `git worktree add` at commit, fetch on miss,
  LRU by size. URL guard: https/ssh only, reject file:// and local paths, resolve host and block
  private/loopback/link-local, `-c protocol.file.allow=never`, no hooks. Report clone_ms separately.
- `internal/engineclient`: spawn `reprogate-engine --uds`, wait ready, gRPC client; a fake engine for tests.
- `cmd/reprogate`: `triage` subcommand, `--json`, `--tiers`, `--engine-bin`.

## Acceptance
```
source scripts/env.sh
make proto
scripts/locked go vet ./...
scripts/locked go test -race ./...
# after Agent B lands:
make build && ./bin/reprogate triage bench/data/reports/<slop-id>.md --repo https://github.com/curl/curl --commit <sha>
```
Output must include: verdict kind, confidence, signals with evidence, `latencies` per tier,
`clone_ms` separate, `trace.steps` with planner reasons and stop reason.
