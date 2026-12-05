# Threat model

Reviewed against M1 by agent F (2026-12-05). The findings and their tests are in
`docs/agents/status/F.md`.

## Attacker

The main attacker is a **reporter**. A reporter fully controls:
- the report title and body, plus attachments and PoC code later;
- the repository URL and commit. This means they can also control **the repository content**: file
  names, file contents, symlinks, `.gitattributes`, submodules, history size, and what a hostile git
  server sends back (redirects, `ERR` packets, sideband text);
- the DNS answers for any hostname they own.

The reporter does not control the operator's machine, the engine socket, or the Go↔Rust wire.

Secondary attackers, which are in scope for hardening only:
- **Local users** on a shared host. They can create files in shared temp directories.
- **Network peers** that can reach a `--listen` engine port in compose mode.

Goals an attacker may have:
1. Verdict integrity: get slop accepted as plausible or real, or get real reports thrown out.
2. SSRF into the operator's network.
3. Code execution or file reads on the triage host.
4. DoS: make one report cost minutes of CPU, or fill the disk.
5. Manipulate the operator: terminal escape sequences, or text that misleads the human reviewer.
6. Prompt injection into the LLM tiers (T3, CriticAgent), from M2 on.

## Mitigations in M1

| Threat | Mitigation | Where |
|---|---|---|
| SSRF via repo URL | Only https and ssh are allowed. No userinfo for https, no query or fragment. The host must be a DNS name (IP literals are refused). Every resolved address must be public: loopback, RFC 1918, link-local/metadata, CGNAT, NAT64, documentation ranges and 240/4 are refused. The path has 2–6 strict segments with no leading `-`. The clone URL is rebuilt from the parsed parts. | `services/repo-cache/urlguard.go` |
| SSRF via git itself | `protocol.allow=never` with only https and ssh allowed. `file`/`ext` are off. `http.followRedirects=false`. The environment is wiped, so there are no proxy variables and no credential helper or prompt. | `services/repo-cache/cache.go` (`hardenedConfig`, `run`) |
| Option injection into git | A leading `-` is refused in the URL and in every path segment. `--` comes before the URL in `clone`. `--end-of-options` is used in `rev-parse`. The commit must be hex. | `urlguard.go`, `cache.go` |
| Malicious repo config, hooks, filters | The clone is bare (remote config and hooks are not copied). `core.hooksPath=/dev/null` and `core.fsmonitor=false`. System and global config are off, so `.gitattributes` filters have no driver and stay inert. `GIT_LFS_SKIP_SMUDGE=1`, `submodule.recurse=false`, `transfer.fsckObjects=true`. Covered by a test (`TestWorktreeOfHostileRepoIsInert`). | `cache.go` |
| Symlinks in the repo | `core.symlinks=false` checks symlinks out as plain files. The indexer walk never follows symlinks. Snippet reads re-canonicalize the path and require it to stay under the root. | `cache.go`, `crates/indexer/src/build.rs` (`walk`), `resolve.rs` (`read_line`) |
| Commit from a fork network (F-01) | The commit must be reachable from a branch of the named repository. Lazy partial-clone fetch is off for local queries (`GIT_NO_LAZY_FETCH=1`). Fetching by SHA was removed. | `cache.go` (`onBranch`, `noLazyFetch`) |
| Mirror cache poisoning across ports (F-07) | A non-default port is part of the cache key. | `urlguard.go` (`Key`) |
| ssh to reporter-chosen hosts (F-08) | `-F /dev/null` (the operator's ssh config is not used), a separate known_hosts file under the cache, no agent/X11 forwarding, no LocalCommand. `SSH_AUTH_SOCK` is not passed through. | `cache.go` |
| Server text in errors reaching the terminal (F-04) | git stderr has control, C1 and bidi characters replaced and is cut on a rune boundary. Evidence strings derived from the report go through `clip` (`%q`). Snippets have control characters replaced. The verdict JSON is written with `encoding/json` (C0 escaped, HTML escaped). | `cache.go` (`sanitizeTerminal`), `pkg/triage/tools.go` (`clip`), `crates/indexer/src/resolve.rs` (`clean_snippet`) |
| Path traversal from claims | A claimed path is only looked up in the index map, never joined onto the filesystem. `..`, `~`, backslash and control characters are rejected. EnsureIndex requires a lowercase hex key and a full SHA, and the worktree must canonicalize under `--allow-root`. | `crates/indexer/src/resolve.rs`, `cache.rs` |
| Engine reachable over TCP (F-06) | `--listen` refuses to start without `--allow-root`. Compose passes it. | `crates/engine/src/main.rs`, `deploy/docker-compose.yml` |
| Engine socket hijack by local users (F-05) | The socket directory must be a real directory owned by us with mode 0700. This also applies to the `XDG_RUNTIME_DIR`/`TMPDIR` fallback. The socket is created in a fresh `engine-*` subdirectory and chmodded to 0600. | `internal/engineclient/spawn.go` (`secureDir`), engine `main.rs` |
| ReDoS / huge input | Only the Rust `regex` crate is used (linear time). The body is capped at 512 KiB on a char boundary. Output lists are capped (512 references, 64 blocks). The CLI caps reports at 1 MiB. gRPC requests are capped at 4 MiB (tonic default). Measured worst hostile 512 KiB input: about 130 ms in release (`crates/extractor/tests/adversarial.rs`). | `crates/extractor`, `cmd/reprogate` |
| Invalid UTF-8 in report fields (F-02) | The pipeline coerces title and body to valid UTF-8 before any engine call. The CLI cuts titles on a rune boundary. | `pkg/triage/pipeline.go`, `cmd/reprogate/main.go` |
| Lookup CPU amplification (F-03) | Nearest-name search has a DP-cell budget, a posting-list budget and a maximum query length. The path-suffix search is a single pass with no per-file allocation. | `crates/indexer/src/names.rs`, `resolve.rs` |
| Huge or binary files in the repo | Files over 16 MiB are listed but not read, and files over 2 MiB are not parsed. Files with NUL bytes are skipped for symbols. Walk caps: 400k files, depth 48. tree-sitter is capped at 2M nodes per file. | `crates/indexer/src/build.rs` |
| Prompt injection (T3, Critic) | Design: T3 gets no tools, input is sanitized and delimited, output must match a JSON schema, and the Critic sees structured signals only. Fixtures and a contract are ready (`tests/adversarial/testdata/prompt_injection/`). | M2/M3 |

## Residual risks (open)

- **DNS rebinding between the guard and git.** The guard resolves the host, then git resolves it again.
  An attacker DNS server with TTL 0 can answer with a public IP first and `169.254.169.254` or
  `10.x` second. `http.followRedirects=false` closes the redirect variant only. The fix is the M4
  fetch proxy: git goes through an egress proxy that connects to the guard-pinned IP and enforces the
  public-only rule on every connection. Until then, use `Guard.AllowHosts` (for example
  github.com, gitlab.com) in any deployment that has internal services.
- **No repository size cap.** Clone and fetch have only a time limit (10 min). A huge repository can
  fill the disk or index memory (the symbol and identifier sets are bounded only by repo content).
  Planned: a byte cap in the fetch proxy (M4), plus a disk-usage watchdog on the cache.
- **Engine work is not cancelled.** EnsureIndex, Lookup and BatchVerify run on `spawn_blocking`
  threads. A client timeout does not stop them. F-03 bounds each lookup, but a cold index build of a
  large hostile repository still runs to completion.
- **Repeated full-file reads in line lookups.** Each LINE claim reads the whole file (up to 16 MiB).
  With 512 claims against a 16 MiB file that is about 8 GiB of reads per report: seconds, not
  minutes. A per-index line-offset cache would fix it.
- **Partial worktree after SIGKILL.** If the process is killed in the middle of `worktree add`, a
  partial directory can remain, and it later counts as a cache hit. References could then look
  missing. Ordinary errors and timeouts already remove the directory.
- **Eviction can remove a worktree that is being indexed.** This happens only when more than
  `MaxWorktrees` checkouts run at once, because the worktree in use was just touched.
- **ssh offers the operator's default keys** (`~/.ssh/id_*`) to any ssh host a reporter names. The
  attacker learns the public keys, which can link identities. Prefer https URLs, or restrict ssh with
  `AllowHosts`.
- **Report text in agent facts and evidence.** `State.Facts["references"]` and T1 evidence quote
  report text (clipped and `%q`-quoted). A claimed signature can carry about 160 characters of free
  text into mismatch evidence (fixture `pi-07`). This matters once a Critic or LLM reads evidence:
  delimit it as data there.
- **Bidi and other format characters** (U+202E and similar) are not removed from snippets or
  references in the JSON. They are harmless in JSON, but a web UI must render them inertly.
- **Standalone `--uds` socket.** If an operator points `--uds` at a shared directory, the socket
  briefly has umask permissions between `bind` and `chmod`. The CLI is not affected: it always uses a
  private 0700 directory.

## Later milestones (unchanged plan)

| Threat | Surface | Planned mitigation | Milestone |
|---|---|---|---|
| Zip / tar bombs | intake | ratio, total size and entry count limits | M4 |
| Sandbox escape | sandbox | `--network none`, read-only rootfs, non-root, cap-drop ALL, seccomp, pids/mem/cpu/time limits; gVisor/Firecracker | M2 |
| Fork bombs / resource exhaustion | sandbox | pids limit, cgroups, wall clock | M2 |
| Malicious build scripts | sandbox build phase | same isolation as run; egress allowlist only during build | M2 |
| Webhook spoofing | gateway | HMAC signature verification (GitHub, HackerOne), replay window | M4 |
| Secrets exposure | sandbox, logs | no secrets in sandbox; redaction in evidence | M2 |
