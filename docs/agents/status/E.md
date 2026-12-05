# Agent E: bench seed + runner (M1)

Status 2026-12-05: **done, not committed** (the lead commits). All four acceptance commands pass.

## Dataset: 17 items (10 slop, 7 valid)

| label | n | items |
|---|---:|---|
| hallucinated | 3 | curl-slop-3125820, curl-slop-3125832, curl-slop-3466883 |
| unfounded | 7 | curl-slop-2823554, curl-slop-2887487, curl-slop-3392174, curl-slop-3395218, curl-slop-3459636, curl-slop-3506159, curl-slop-3516186 |
| plausible (true label: reproduced) | 7 | curl-valid-CVE-2023-38039, -2023-38545, -2023-46218, -2024-2398, -2024-6197, -2024-7264, -2025-9086 |

- One file per item: `bench/data/<id>.yaml`. Report text: `bench/data/reports/<id>.md`, which holds `# <H1 title>` and then
  `vulnerability_information` from `https://hackerone.com/reports/<id>.json`, verbatim. A trailing newline is added only
  when the body lacks one. Each item records `created_at`/`disclosed_at`. No reporter usernames are stored.
- **Slop commit:** the curl release tag current at the report's `created_at`, as the peeled `^{}` SHA, checked against `git ls-remote`.
  Each slop item cites the maintainer's public classification: bagder's gist, revision 95a02e1, updated 2026-10-28.
- **Slop label evidence:** checked against a blobless bare clone at that commit (`git cat-file -e`, `git grep -w`, `git show`).
  Every note gives the exact evidence: the missing symbols, or the real file:line plus the reason it is not a bug.
- **Valid items:** taken from `https://curl.se/docs/vuln.json`, each with a disclosed H1 report and a fixing commit.
  `commit` is the `last_affected` release tag (peeled) and `fix_commit` is the vuln.json GIT `fixed` SHA.
  I checked each fix with `git describe --contains`: every one first lands in the release after `commit`.
  Label: `plausible`, with `true_label: reproduced`.
- **Label leak (open issue):** after disclosure, curl renames the H1 title to `CVE-XXXX-YYYY: ...`.
  The YAML `title`, which is what the runner passes as `--title`, has that prefix stripped.
  The verbatim `# ` heading in the `.md` file still carries the CVE id, and the engine reads that file.
  For M3: either have the runner pass a body without the heading, or have the engine ignore headings.
- **Hallucinated vs unfounded is rare in this list.** Of the reports I read, most cite real curl code (often with
  shifted line numbers) and claim a bug that does not exist. I labeled them strictly: `hallucinated` only when the
  cited curl symbols or quoted code do not exist at the commit.

### Skipped candidates and why
- None were skipped because a report was undisclosed or its JSON missing. All 49 gist reports and all 7 chosen CVE reports returned HTTP 200 JSON.
- 3400831: left out as ambiguous. The macro `CURLX_SET_BINMODE` is real (lib/curlx/binmode.h), but the cited
  `include/tool_binmode.h` does not exist. The report mixes a wrong path with real code.
- 3418528: left out as ambiguous. It cites `Curl_ldap_err2string`; the real function is `Curl_ldap_err2string_a`.
  The cited os400sys.c:741 strcpy is real but sits in another function.
- 2871792: left out as a near-duplicate of 2823554 (same OpenSSL backtrace).
- The other 30-odd gist entries were not examined in depth yet. They are candidates for M3 (target ≥ 40).

### Index title check (`bench/data/sources/curl-ai-slop-index.yaml`)
I compared the index against the raw gist (`gh api gists/07f7581f6e3d78ef37dfbfc81fd1d1cd`). It has the same 49 ids,
and the gist's numbering skips 46. Content mismatches:
- 3418528: the gist has an em dash ("os400sys.c) — stack-buffer-overflow"); the index had "-".
- 3452725: the gist title starts with "Title: ".

Formatting differences: 2199174 has a trailing period in the gist; 3117697 and 3231321 have backticks.
All titles are now copied verbatim from the gist, and `verified_titles: true` is set.

## Runner: `bench/cmd/run` (stdlib only)
- I avoided `gopkg.in/yaml.v3` because go.mod has no dependencies and bench/ must not change it. Items use a flat
  `key: value` subset (bare text, or JSON-style double-quoted strings). The parser rejects anything else, and
  `_schema.yaml` documents this.
- `--validate` checks:
  - required fields (id, source_url as https, label from the 7 kinds, repo, 40-hex commit, report_file that exists and is non-empty);
  - the optional fields fix_commit (40-hex) and true_label;
  - that the id matches the file name;
  - unknown keys and duplicate ids.

  It prints counts by label and exits 1 on any problem.
- Default mode runs `<bin> triage <report> --repo --commit --title --cache --timeout --pretty=false --dedup=false [--fake-engine] [--engine-bin]`.
  - **Phase 1 (warm, serial):** one run per distinct repo@commit. Its clone_ms/checkout_ms are reported as
    "cold repo cache" and kept separate from tier latency. This phase exists because repo-cache locks only within
    one process: parallel CLI processes doing a cold clone of the same mirror would race.
  - **Phase 2 (timed, `--parallel N`, default 2):** all items. It reports the confusion matrix (label × verdict,
    plus an `error` column), precision/recall per kind (0/0 shown as n/a, JSON null), and p50/p95 (nearest rank)
    per tier from `latencies_us` plus `total_us`. Process wall time and the timed phase's clone/checkout are also
    reported, each separately. Throughput is successful reports / wall time. The run ends with the MVP line.
  - Other flags: `--dedup` (default off, so warm-up and repeated runs do not flag items as duplicates), `--warm=false`,
    `--filter`, `--data`, `--out`, `--cache` (default `$RG_CACHE` or ~/.cache/claude-build/reprogate).
  - Writes `bench/out/<UTC date>.json` and `.md`; `bench/.gitignore` ignores `/out/` (the root .gitignore already has `/bench/out/`).
  - Exits 1 if any timed run fails.
- Tests (`metrics_test.go`, `items_test.go`) cover nearest-rank percentiles, confusion counts and axes,
  precision/recall including undefined cases, MVP math (errors are neither caught nor flagged), the YAML subset
  parser, and item validation.

## Acceptance outputs (2026-12-05)
```
$ scripts/locked go vet ./bench/...            # no output, exit 0
$ scripts/locked go test ./bench/...
ok  	github.com/reprogate/reprogate/bench/cmd/run	0.007s
$ go run ./bench/cmd/run --validate
items: 17 valid
  plausible     7
  unfounded     7
  hallucinated  3
OK
$ go run ./bench/cmd/run --fake-engine --bin ~/.cache/claude-build/reprogate/bin/reprogate   # exit 0
slop caught: 100.0% (target >= 80), valid wrongly flagged: 100.0% (target <= 5)
(10/10 slop caught, 7/7 valid wrongly flagged, pass: false)     # fake engine says "unfounded" for everything
t0 p50 0.115 / p95 0.289 ms, total p50 0.209 / p95 0.446 ms     # fake engine, meaningless
17 reports in 0.514 s wall = 33.04 reports/s (parallel 2)        # dominated by CLI process start, fake engine
cold: 13 serial runs in 254.7 s; first clone 128792 ms; checkout p50 8244 / p95 18771 ms (blobless, PC under load)
```
I measured the cold clone/checkout numbers with the PC under load from other agents, so treat them as an upper bound.

## Notes for others
- G (repo-cache): during warm-up, the first run for curl-8_11_0 (b1ef0e1a) reported `checkout_ms=0` even though the
  worktree was new. Other new commits took 4-19 s. Possibly a timing or reporting quirk; worth a look.
- Disk: the dry run left curl mirrors/worktrees under `$RG_CACHE/repos` (about 110 MB + 350 MB). I keep my blobless
  label-checking clone at `$RG_CACHE/repos/curl-bench.git` (76 MB) for the M3 expansion; delete it if not needed.
  Temp data in `bench-tmp/` is deleted.

## Lead follow-up (2026-12-05)
- Label leak fixed: curl adds a "CVE-YYYY-NNNN: " prefix to the H1 title when it discloses a report.
  That prefix is stripped from line 1 of the 7 `curl-valid-*.md` files, so line 1 is the reporter's
  original title. Bodies contain no CVE id.
- First real-engine runs are summarized in README.md ("Measured numbers").
