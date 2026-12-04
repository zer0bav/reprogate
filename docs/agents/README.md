# Dev agents (goal-driven)

Each subagent owns directories and works from one goal file. Loop: implement → run acceptance commands →
fix, until every command exits 0. No early stop. Heavy builds only via `scripts/locked` (6 GB RAM cap).
Report progress, blockers and **measured** numbers in `status/<id>.md`.

Prompt template for launching an agent:
> You are agent <ID> on ReproGate. Read CLAUDE.md, docs/architecture.md and docs/agents/goals/<ID>.md.
> Work only in your owned directories; code against proto/ (do not change it: ask the lead).
> `source scripts/env.sh`; run heavy builds through `scripts/locked`. Never write to /tmp.
> Loop until every acceptance command passes, then update docs/agents/status/<ID>.md with numbers.

| ID | Goal file | Milestone | Run order |
|---|---|---|---|
| B | goals/B-rust-core.md | M1 | parallel |
| G | goals/G-go-core.md | M1 | parallel |
| E | goals/E-bench.md | M1 seed | parallel |
| F | goals/F-adversarial.md | M1 review | after B, G |
| C | goals/C-sandbox.md | M2 | later |
| D | goals/D-llm-router.md | M2+ | later |
| A | goals/A-ingress.md | M4 | later |
