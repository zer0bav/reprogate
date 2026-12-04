# ReproGate: working rules

- Chat with the user in Turkish. All code, UI strings, CLI output, logs and docs in English.
- Spec: docs/architecture.md. Product agents: docs/agents/product-agents.md. Dev agent goals: docs/agents/goals/.
- `source scripts/env.sh` before any build. Go lives at ~/.cache/claude-build/toolchains/go (not on PATH).
- /tmp is RAM (6 GB cap shared by all agents): never put build output, repo mirrors, venvs there.
  Everything goes to ~/.cache/claude-build/reprogate/.
- Heavy builds only through `scripts/locked …` (global flock, one build at a time), `CARGO_BUILD_JOBS=2`.
- `proto/` is the contract. Only the lead changes it; agents code against it.
- Measure, don't claim: every speed/accuracy statement needs a bench number.
- Conventional commits; commit after each milestone.
- LLM live tests (Ollama, opencode) only when the user says the machine is idle; otherwise httptest mocks.
