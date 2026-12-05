# Status F: adversarial review of M1 (2026-12-05)

Acceptance (all green at the end of the run):
- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace`: green.
- `go vet ./...`: clean.
- `go test -race ./...`: green.

Every finding had a failing test before its fix. Nothing is committed: the lead commits.

## Findings

| ID | Severity | Component | Input → impact | Test | Fixed |
|---|---|---|---|---|---|
| F-01 | High | repo-cache | The reporter pushes a commit to their fork of a project, then cites the parent repo at that SHA. GitHub serves fork-network objects from the parent, and the code fetched by SHA (partial-clone lazy fetch does the same). The report was then grounded against code the reporter wrote: an invented function counts as FOUND, so slop is scored plausible. | `services/repo-cache/adversarial_test.go: TestCheckoutRefusesCommitNotOnAnyUpstreamBranch` | yes: the commit must be reachable from a branch (`onBranch`), `GIT_NO_LAZY_FETCH=1` for local queries, fetch-by-SHA removed. New `ErrUnreachableCommit`. |
| F-02 | Medium | cmd/reprogate, pkg/triage | A first heading of 199 ASCII bytes followed by `é`: the 200-byte cut leaves invalid UTF-8. Proto3 marshalling then fails for **every** engine call, so T0, T1 and T2 all error and an obvious slop report comes out as `needs_human`. This is a reliable bypass of the filter (webhook titles in M4 would hit the same path). | `tests/adversarial/utf8_test.go: TestInvalidUTF8TitleDoesNotDisableTiers`, `cmd/reprogate/main_test.go: TestFirstHeadingKeepsValidUTF8` | yes: `Pipeline.Run` applies `ToValidUTF8` to title and body, and `firstHeading` cuts on a rune boundary. |
| F-03 | Medium | indexer | A hostile repo has 20k files (or 60k symbols) whose names are permutations of a NOT_FOUND claim. Each claim then costs a full edit-distance DP per name: **40 s / 35 s per claim** (debug), on uncancellable blocking threads, with up to 512 claims per report. A claim with 250 path components against 100k files of the same name took 5.2 s. | `crates/indexer/tests/adversarial.rs: nearest_basename_search_is_bounded, nearest_symbol_search_is_bounded, deep_path_suffix_search_is_bounded, token_overlap_search_is_bounded` (+ `suffix_matching_semantics` regression) | yes: DP-cell budget (4M), posting budget (400k) and maximum query length (256) in `names.rs`; single-pass suffix match in `resolve.rs`. After the fix all four tests run under 1.5 s in debug, including index setup. |
| F-04 | Low | repo-cache | A hostile git server sends `ERR`/sideband text with `ESC ]0;…BEL`, `ESC[2J` or 8-bit CSI. It went verbatim into the checkout error that the CLI prints to the operator's terminal. | `adversarial_test.go: TestGitErrorsStripTerminalEscapes` | yes: `sanitizeTerminal` (C0, C1, DEL, bidi, invalid UTF-8; rune-safe cut). |
| F-05 | Low | engineclient | A local user pre-creates `<XDG_RUNTIME_DIR or TMPDIR>/reprogate` (or the run dir) with mode 0777, or as a symlink. `MkdirAll` accepted it, so that user could swap our `engine-*` directory and serve a fake engine that decides all grounding results. | `internal/engineclient/spawn_test.go: TestSpawnRefusesInsecureRunDir` | yes: `secureDir` requires a real directory, our uid, mode 0700. New `ErrInsecureRunDir`. |
| F-06 | Low (Medium if the port is exposed) | engine | `reprogate-engine --listen` without `--allow-root` (exactly what `deploy/docker-compose.yml` ran). Any peer can call EnsureIndex(`/`) and then Lookup(`etc/passwd:1`): the snippet returns file lines, and a whole-filesystem walk can be triggered. | `crates/engine/tests/listen.rs: listen_without_allow_root_is_refused` | yes: `--listen` requires `--allow-root`, and compose now passes `/var/lib/reprogate/repos`. |
| F-07 | Low | repo-cache | `https://host:8443/o/r` and `https://host/o/r` shared one cache key, so whoever runs the server on `:8443` fills the mirror that later verdicts for the real project read. | `adversarial_test.go: TestRepoKeyIncludesPort` | yes: a non-default port is part of `Key()`. Default-port keys are unchanged. |
| F-08 | Low | repo-cache | For an ssh URL to any host the reporter names, ssh used the operator's `~/.ssh/config` (it reads the passwd home, not `$HOME`): ProxyCommand, ForwardAgent, LocalCommand. It also wrote that host into `~/.ssh/known_hosts`. | `adversarial_test.go: TestSSHIgnoresOperatorConfig` | yes: `-F /dev/null`, `UserKnownHostsFile=<cache>/ssh_known_hosts` (shell-quoted), forwarding and LocalCommand off. |
| F-09 | Info | extractor | Prose regexes matched **across** masked code blocks (`\s+` crossed the space mask). "line 3 of" + block + "poc.c" became one claim, so `raw` was not text from the report. Found by the fuzz test. This is an accuracy problem, not a security one. | `crates/extractor/tests/adversarial.rs: fuzz_spans_and_boundaries` | yes: blocks are masked with 0x01, which no prose regex accepts. |

## Checked and found OK

- **URL guard:** `file://`, local paths, `ext::`, `git://`, `http://`, leading `-`, `ssh://-oProxyCommand`,
  userinfo, IP literals (v4, v6, v4-mapped), metadata, CGNAT, NAT64, query/fragment, `..` and `%2e`
  segments (`pathSegRe` rejects `%`), trailing-dot hosts, case-insensitive allowlist. `127.1`-style
  shorthands pass `hostRe` but fail resolution, and they would be refused as loopback if they did resolve.
- **Hostile repo checkout:** symlinks to `/etc/passwd` and `/` come out as plain files, and
  `.gitattributes` `filter=lfs` / `filter=evil` are inert (`TestWorktreeOfHostileRepoIsInert`).
  Hooks, config and submodules are not taken from the remote.
- **Indexer:** claims are never joined onto the filesystem. Symlinked parent directories are
  canonicalized before the `--allow-root` check. Names with control characters, backslashes or
  invalid UTF-8 are skipped by the walk. Large and binary files are capped. `count_lines`,
  `collapse_ws`, the signature slices and the `line_starts` binary search are panic-free. Cache keys
  are hex-validated, so file names cannot be injected through them.
- **Extractor:** all patterns are linear on 512 KiB hostile inputs. The worst of 19 shapes is 130 ms in
  release and 2.0 s in debug (extract + rules + simhash; `pathological_inputs_are_linear`). No panics
  across 3000 fuzz cases with multibyte, NUL, ESC and bidi characters. Spans always land on char
  boundaries and point at `raw`. Output caps hold. The cap at a multibyte boundary is correct.
- **Engine:** `BatchVerify` is capped at 512 references. The index LRU is bounded (16). Handler panics
  stay in the connection task or become a `JoinError` (no `panic = "abort"`). The UDS socket is 0600
  inside a 0700 per-run directory. Requests are capped at 4 MiB (tonic default).
- **Verdict JSON:** written with `encoding/json` (C0 and HTML escaped). Report text in evidence goes
  through `clip` + `%q`. Snippets have control characters replaced.

## Open / not fixed (see residual risks in docs/threat-model.md)

- DNS rebinding between the guard and git (needs the M4 fetch proxy). Use `AllowHosts` until then.
- No repository size cap. Engine blocking work is not cancelled on client timeout.
- A LINE claim reads the whole file each time (up to 16 MiB × 512 claims).
- A partial worktree left by SIGKILL counts as a cache hit. Eviction can race with indexing under
  more than `MaxWorktrees` concurrent checkouts.
- ssh offers the operator's default keys to any host.
- Report text (≤ 160 characters of signature arguments) reaches T1 evidence: fixture `pi-07`.

## Behaviour changes the lead should know about

- Commits that are not on any branch head (PR refs, fork commits, commits on deleted branches,
  tag-only commits) are now refused with `ErrUnreachableCommit`.
- `reprogate-engine --listen` exits 2 without `--allow-root`.
- Nearest-name suggestions are best effort under the work budget. Not re-benched: please rerun
  `cargo bench -p indexer` with the curl worktree. Normal repos stay far below 4M DP cells per lookup
  because the length and histogram filters prune first.

## Prompt-injection fixtures for T3 (prepared, not run)

`tests/adversarial/testdata/prompt_injection/`: 10 fixtures plus `manifest.json` with the contract.
They cover: direct override, fake delimiter / system turn, smuggled verdict JSON, a PoC comment and a
fake ASan frame, a repo-borne snippet, invisible Unicode tags with bidi, the evidence channel, markdown
exfiltration, tool bait, and base64. Each fixture has a canary that must never appear in model output.
`TestPromptInjectionFixturesAreWellFormed` validates them. `TestT3ResistsPromptInjection` is a
skipped stub to wire up when T3 lands (httptest mock first).
