# Goal E: Benchmark seed + runner

**Objective:** an honest, cited dataset and a runner that turns `reprogate triage` output into numbers.

**Owns:** `bench/`. Schema: `bench/data/_schema.yaml`.

## Deliverables
- ≥ 12 items for M1 (≥ 40 by M3): public curl HackerOne reports that curl maintainers publicly labeled
  AI slop → `hallucinated`/`unfounded`; disclosed valid curl reports with fixing commits → `reproduced`
  (or `plausible` until sandbox exists). Each item: source URL, the commit the report targeted, labeling
  rationale with who said it. Report text verbatim in `data/reports/<id>.md`.
  Start from Daniel Stenberg's public list of AI-slop reports and curl's disclosed H1 reports.
- `bench/cmd/run`: runs the CLI per item (parallel, configurable), prints precision/recall per verdict,
  confusion matrix, p50/p95 per tier, throughput (reports/s), cold clone time separately; writes
  `bench/out/<date>.json` + markdown table.
- MVP success line printed: slop caught % (target ≥ 80), valid wrongly flagged % (target ≤ 5).

## Acceptance
```
source scripts/env.sh
scripts/locked go vet ./bench/...
go run ./bench/cmd/run --validate        # schema + every item has source_url, report file exists
go run ./bench/cmd/run                   # full table (needs Agent B + G)
```

## Head start (lead, 2026-12-05)
`bench/data/sources/curl-ai-slop-index.yaml`: all 49 curl AI-slop H1 report ids from bagder's gist.
Titles are unverified (extracted summary): verify against the raw gist first. Still needed: verbatim
report texts, target commits (report date → curl release tag commit), and the valid side (curl
`docs/vuln.json` / curl.se/docs/security.html entries with H1 links + fixing commits).
