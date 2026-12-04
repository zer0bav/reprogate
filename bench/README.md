# bench

Labeled dataset + runner. Every item cites its public source.

- `data/<id>.yaml`: `id, source_url, label (verdict kind), repo, commit, fix_commit?, notes, report_file`
- `data/reports/<id>.md`: report text, verbatim from the public disclosure
- `cmd/run`: runs `reprogate triage` per item, prints precision/recall per verdict,
  confusion matrix, p50/p95 latency per tier, cold-clone time separately.

Targets: M1 ≥ 12 seed items, M3 ≥ 40, later 200+.
MVP success: ≥ 80% slop caught, ≤ 5% valid reports wrongly flagged.
