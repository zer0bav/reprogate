# Goal D: LLM router (M2+)

`services/llm-router`: `Complete(ctx, req)` with JSON-schema output. Adapters: OpenAI-compatible (OpenAI,
OpenRouter, Groq, Together, DeepSeek, vLLM, Ollama, llama.cpp, LM Studio), Anthropic, Gemini, opencode server.
Per-stage model choice, fallback chains, timeouts, budget caps, response cache by prompt hash, per-tenant keys,
YAML config with hot reload. Unit tests with httptest mocks; live tests against local Ollama/opencode only
when the user says the machine is idle.
