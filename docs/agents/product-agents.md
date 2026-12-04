# Product agents (goal-driven)

ReproGate's pipeline is run by agents that pursue an explicit **Goal** under a **Budget**. Every decision is
recorded in an `AgentTrace` (proto: `reprogate/v1/agent.proto`) and shipped with the verdict, so a human can
audit why triage stopped where it did. Runtime: `pkg/agent`.

## Loop
```
state := initial(report)                       // structured, sanitized
for !goal.Done(state) && budget.ok():
    tool, reason := planner.Next(state, done, tools)
    if tool == nil: stop(NO_TOOLS_LEFT)
    signals, err := tool.Run(ctx, state)       // per-tool timeout
    state.add(signals); state.verdict, state.confidence = fuser.Fuse(state.signals)
    trace.append(step{tool, reason, outcome, duration, signal_ids, confidence_after})
    if any hard signal: stop(HARD_SIGNAL)
```

## Agents
| Agent | Milestone | Goal | Tools | Planner |
|---|---|---|---|---|
| **TriageAgent** | M1 | confidence ≥ τ (default 0.85) or hard signal, at minimum cost | `t0_dedup`, `t0_rules`, `t1_grounding`, `t2_classifier`; `t3_llm`, `t4_sandbox` registered and disabled in M1 | `CheapestFirstPlanner` (deterministic, no LLM) |
| **ReproAgent** | M2 | obtain a sanitizer crash / observable effect matching the claimed bug class at the commit | runs **inside the sandbox only**: build, run PoC, edit PoC; backend opencode or Ollama via llm-router | LLM planner, step + cost budget |
| **CriticAgent** | M3 | refute the current verdict; downgrade to `needs_human` when it succeeds | none: reads structured signals and references only, never raw report text | single LLM call, JSON schema |

## Safety rules
- Raw report text reaches only: the extractor (Rust, no LLM), text features, the classifier, and the T3 LLM
  assessment, which **has no tools**, gets sanitized and delimited input, and must answer with schema-validated JSON.
- Tool-using agents (ReproAgent) receive structured input (code blocks, resolved references, build recipe)
  and execute only inside the sandbox with network off.
- Budgets are hard: steps, wall time, USD. A run that exceeds its budget stops with `BUDGET_*` and the verdict
  falls back to `needs_human` when confidence is below τ.
- Planners are swappable; the deterministic planner is always the fallback when no LLM is configured.

## Dev-side agents
The code itself is built by goal-driven subagents too: each has a goal file in `docs/agents/goals/` with
owned directories, contracts, and exact acceptance commands; it loops until they all pass and reports in
`docs/agents/status/<id>.md`.
