# Threat model (stub, filled by Agent F)

Attacker controls: report text, attachments, PoC code, claimed repo URL/commit, webhook requests.

| Threat | Surface | Planned mitigation | Status |
|---|---|---|---|
| Prompt injection via report text | T3 LLM, CriticAgent | T3 has no tools; sanitized + delimited input; JSON schema output; CriticAgent sees structured signals only | design |
| Path traversal / symlink escape | indexer lookups from extracted paths | normalize, reject `..`/absolute, resolve inside worktree root, do not follow symlinks out | M1 |
| ReDoS | extractor regexes | Rust `regex` (linear time), input size cap, span caps | M1 |
| Huge / binary input | intake, extractor | byte caps, UTF-8 lossy, truncation flag | M1 |
| SSRF via repo URL | repo-cache | https/ssh only, no file:// or local paths, resolve + block private/link-local IPs, `protocol.allow` git config | M1 |
| Malicious repo (hooks, filters, huge) | repo-cache, indexer | bare clone, no hooks, `core.fsmonitor`/filters disabled, size + file-count caps | M1 |
| Zip / tar bombs | intake | ratio + total size + entry count limits | M4 |
| Sandbox escape | sandbox | `--network none`, read-only rootfs, non-root, cap-drop ALL, seccomp, pids/mem/cpu/time limits; gVisor/Firecracker | M2 |
| Fork bombs / resource exhaustion | sandbox | pids limit, cgroups, wall clock | M2 |
| Malicious build scripts | sandbox build phase | same isolation as run; egress allowlist only during build | M2 |
| Webhook spoofing | gateway | HMAC signature verification (GitHub, HackerOne), replay window | M4 |
| Secrets exposure | sandbox, logs | no secrets in sandbox; redaction in evidence | M2 |
