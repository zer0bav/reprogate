# Goal F: Adversarial review (after B and G)

Fresh-context attack on M1: path traversal/symlink escape in indexer, ReDoS + huge/binary input in extractor,
SSRF + malicious git config in repo-cache, engine socket permissions, prompt-injection fixtures prepared for T3.
Write failing tests first in `tests/adversarial/`, fix criticals, update `docs/threat-model.md`.
Acceptance: adversarial suite green in CI; every finding has a test.
