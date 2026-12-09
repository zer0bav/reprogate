# ReproGate

**A spam filter for security reports that checks instead of guessing.**

Open-source maintainers now receive a steady stream of AI-generated vulnerability reports: confident,
well-formatted, and wrong. Each one costs a maintainer an hour to disprove. ReproGate does that first
hour automatically. It reads a report, checks every claim against the real source code at the reported
commit, can ask a language model for a second opinion (with no tools), and runs the proof of concept in
an isolated sandbox. The output is a verdict, a confidence, and the evidence behind it.

ReproGate never closes a report on its own. **A human always confirms.**

> **Status: M1 works end to end; M2 is in progress. The accuracy target is not met yet.**
> Every number in this file comes from `bench/` or `cargo bench` and says when it was measured.
> If a number is missing, it has not been measured.

---

## Contents

- [How it works in one picture](#how-it-works-in-one-picture)
- [The tiers](#the-tiers)
- [How the decision is made (the ML part)](#how-the-decision-is-made-the-ml-part)
- [The agent that runs the tiers](#the-agent-that-runs-the-tiers)
- [Measured results](#measured-results)
- [What is built and what is missing](#what-is-built-and-what-is-missing)
- [Architecture](#architecture)
- [Security model](#security-model)
- [Quickstart](#quickstart)
- [Repository layout](#repository-layout)
- [License](#license)

---

## How it works in one picture

```mermaid
flowchart LR
    R[/"Report<br/>(markdown, untrusted)"/] --> T0
    subgraph cheap["Cheap: milliseconds, no network"]
        T0["T0 · text rules<br/>+ near-duplicate check"]
        T1["T1 · source grounding<br/>does the cited code exist?"]
        T2["T2 · local style model<br/>does it read like slop?"]
    end
    subgraph costly["Costly: optional"]
        T3["T3 · LLM opinion<br/>no tools, schema-bound"]
        T4["T4 · sandbox<br/>run the PoC with ASan"]
    end
    T0 --> T1 --> T2 --> T3 --> T4
    T0 & T1 & T2 & T3 & T4 -. signals .-> F{{"Fusion<br/>weighted log-odds"}}
    F --> V["Verdict + confidence<br/>+ evidence"]
    V --> H(["Maintainer confirms"])
```

Each tier emits **signals**: small, explainable facts such as "3 of 4 cited functions do not exist in
`lib/`". The fusion step combines them into one verdict. The agent stops early as soon as the verdict is
confident, so most reports never reach the expensive tiers.

The seven verdicts:

| Verdict | Meaning |
|---|---|
| `reproduced` | The PoC crashed the real build in the sandbox, matching the claimed bug class. |
| `plausible` | The evidence points to a real issue; a human should look first. |
| `unfounded` | The cited code exists, but the claimed bug does not follow from it. |
| `hallucinated` | The report relies on files, functions or lines that do not exist. |
| `duplicate` | Near-identical to an earlier report. |
| `out_of_scope` | About something other than this project. |
| `needs_human` | Not enough evidence either way. This is the safe default. |

---

## The tiers

| Tier | What it checks | How | Typical cost |
|---|---|---|---|
| **T0** | Text patterns and duplicates | Rust regex rules (`llm_boilerplate`, `hedged_impact`, `hypothetical_poc`, `severity_inflation`, ...) and a 64-bit simhash. Hamming distance ≤ 3 means duplicate, ≤ 10 is a weak signal. | ~8 ms |
| **T1** | Whether the cited code is real | Extracts file paths, `function()` names, `file.c:123` lines, GitHub blob links and signatures from the report. Then resolves each one against a tree-sitter index of the repository **at the reported commit**. | ~52 ms |
| **T2** | Whether it reads like generated text | A small stylometric model, explained [below](#t2-the-style-model). | ~5 ms |
| **T3** | Whether the claimed bug follows from the code | One LLM call through `llm-router` (Ollama, vLLM, OpenAI-compatible, Anthropic). The model gets the report and T1's findings, has no tools, and must answer in a fixed JSON schema. | model-dependent |
| **T4** | Whether the bug is real | Builds the project with sanitizers and runs the PoC in a locked-down container (no network, read-only, non-root, all capabilities dropped). | seconds to minutes |

T1 does most of the work. Most AI slop names code that is not there: invented functions, wrong
files, line numbers past the end of the file. That is cheap to prove and hard to argue with:

```text
(illustrative)
t1.missing_refs: 3/4 checkable references not found
  - symbol "curl_ws_decode_frame()": NOT_FOUND; nearest candidates: ws_decode_frame, ...
  - line "lib/ws.c:2841": MISMATCH; lib/ws.c has 1471 lines; claimed line 2841
```

---

## How the decision is made (the ML part)

ReproGate does not let one model decide. It collects evidence from several independent checks and adds
it up in a way you can audit line by line. There are two pieces: the **T2 style model** (one signal
among many) and the **fusion** step (which turns all signals into a verdict).

### Signals

Every check produces signals of the same shape:

```text
Signal { name, value ∈ [-1, +1], weight ≥ 0, evidence[] }
          value < 0 → points to slop      value > 0 → points to a real report
```

The weight says how much that kind of evidence should count. The weights encode a deliberate ranking of
trust:

```mermaid
xychart-beta
    title "Signal weights (log-odds per unit of value)"
    x-axis ["missing refs (T1)", "LLM opinion (T3)", "mismatched refs (T1)", "style model (T2)", "grounded refs (T1)", "near duplicate (T0)", "no code refs (T0)", "prompt injection (T3)"]
    y-axis "weight" 0 --> 3.5
    bar [3.0, 2.0, 1.5, 1.5, 1.0, 1.0, 0.8, 0.5]
```

- **Missing references weigh the most (3.0).** "This function does not exist" is a fact, not an opinion.
- **Grounded references weigh little (1.0).** Slop often quotes real code correctly too, so "the file
  exists" proves little.
- **The LLM opinion (2.0) cannot override T1 alone.** A model can be talked into things; the index cannot.
- **Style (1.5) is never enough on its own.** A report that merely *looks* generated is never marked as
  slop unless T1 has checked its references (`TestStyleAloneNeverDecidesSlop`). Real reporters also use
  ChatGPT to fix their English.

### Fusion: weighted log-odds

The fusion step works like a hand-weighted logistic regression, the same idea as a naive Bayes spam filter:

```text
score    = Σ  clamp(value, -1, 1) × weight          (log-odds; prior = 0)
P(real)  = 1 / (1 + e^(−score))                      (sigmoid)
confidence = max(P(real), 1 − P(real))
```

Then:

```mermaid
flowchart TD
    S["signals"] --> H{"hard signal?<br/>(exact duplicate,<br/>sanitizer crash)"}
    H -- yes --> HV["verdict from the hard signal<br/>(reproduced > out_of_scope > duplicate > ...)"]
    H -- no --> C["score = Σ value × weight<br/>P(real) = sigmoid(score)"]
    C --> D{"confidence ≥ 0.6?"}
    D -- no --> NH["needs_human"]
    D -- yes --> P{"P(real) ≥ 0.5?"}
    P -- yes --> PL["plausible"]
    P -- no --> CHK{"was the claim checked?<br/>(T1 references, T3 or T4)"}
    CHK -- no --> NH2["needs_human"]
    CHK -- yes --> FAB{"share of cited code<br/>missing or wrong ≥ 0.34?"}
    FAB -- yes --> HA["hallucinated"]
    FAB -- no --> UN["unfounded"]
```

**Worked example.** A report cites four pieces of code; three do not exist and the text is very template-like:

| Signal | value | weight | contribution |
|---|---:|---:|---:|
| `t1.missing_refs` (3 of 4 missing) | −0.75 | 3.0 | −2.25 |
| `t1.grounded_refs` (1 of 4 found) | +0.25 | 1.0 | +0.25 |
| `t2.slop_probability` (p = 0.85 → value 1 − 2p) | −0.70 | 1.5 | −1.05 |
| `t0.llm_boilerplate` | −1.00 | 0.5 | −0.50 |
| **score** | | | **−3.55** |

P(real) = sigmoid(−3.55) ≈ 0.03, so confidence is 0.97. The fabricated share is 0.75 ≥ 0.34, so the
verdict is **hallucinated**. The CLI prints the top contributions so the maintainer can see exactly why.

Why a hand-weighted model instead of one trained end to end? With 88 labeled reports (56 in train), any
trained model would memorize them. Fixed, explainable weights plus a growing benchmark is the honest choice for
now. The weights are tuned only against `bench/`, and every change is recorded with its bench result.

### T2: the style model

T2 (`crates/classifier`, model `heuristic-v1`) is a small logistic model over eight text features.
It does not look at the code at all, only at how the report is written:

```mermaid
flowchart LR
    TXT["report body"] --> FE["feature extraction<br/>(Rust regex, capped at 512 KiB)"]
    FE --> F1["heading density"] & F2["bullet ratio"] & F3["bold density"] & F4["template words<br/>impact, mitigation, robust..."]
    FE --> F5["empirical verbs<br/>I ran, I bisected..."] & F6["concrete artifacts<br/>addresses, $ commands,<br/>==PID== sanitizer lines"] & F7["has code block"] & F8["length > 900 words"]
    F1 & F2 & F3 & F4 & F8 -- "push toward slop (+)" --> L(("logit"))
    F5 & F6 & F7 -- "push toward real (−)" --> L
    L --> SIG["sigmoid → slop_probability"]
```

| Feature | Coefficient | Intuition |
|---|---:|---|
| bullet ratio | +1.20 | Generated reports are lists of bullets. |
| heading density (per 100 words, capped at 6) | +0.35 | `## Summary / ## Impact / ## Mitigation` |
| template words (capped at 8) | +0.30 | "attacker", "comprehensive", "ensure robust" |
| bold density (capped at 8) | +0.25 | `**Critical**` everywhere |
| more than 900 words | +0.40 | Padding |
| empirical verbs (capped at 5) | −0.45 | People who found a bug say what they *did*. |
| concrete artifacts (capped at 10) | −0.30 | Real crashes leave addresses, commands, sanitizer output. |
| has a code block | −0.30 | |
| intercept | −0.40 | |

Its output enters fusion as `value = 1 − 2p`, so p = 0.5 contributes nothing.

**M5 plan.** Replace `heuristic-v1` with a small fine-tuned encoder (ModernBERT/DeBERTa-small class)
trained on the benchmark plus synthetic slop, exported to ONNX, int8-quantized, and served in-process by
the Rust engine behind the `onnx` cargo feature. The interface stays the same, so fusion does not change.
That training only makes sense once the benchmark is large enough; see [ml/](ml/README.md).

---

## The agent that runs the tiers

The pipeline is driven by a goal-driven **TriageAgent** (`pkg/agent`, `pkg/triage`). It has a goal, a
budget and a set of tools, and it records every step in a trace that ships with the verdict.

```mermaid
sequenceDiagram
    autonumber
    participant A as TriageAgent
    participant P as CheapestFirstPlanner
    participant T as Tools (T0 to T4)
    participant F as Fusion
    loop until the goal is met or the budget is spent
        A->>P: next tool?
        P-->>A: cheapest enabled tool not yet run
        A->>T: run(state)
        T-->>A: signals + facts
        A->>F: fuse(all signals)
        F-->>A: verdict, confidence
        A->>A: goal met? (confident AND T1 evidence present when a checkout exists)
    end
    A-->>A: verdict + evidence + agent trace
```

- **Goal:** a confident verdict. When a checkout exists, a slop verdict also needs T1 evidence.
- **Budget:** max steps, wall time, and USD spent on LLM calls.
- **Planner:** deterministic and cheapest-first (rules < index < local model < LLM < sandbox).
  An LLM planner can replace it later behind the same interface.

Two more agents are designed but not built yet:

| Agent | Goal | Constraint |
|---|---|---|
| **ReproAgent** (M2) | Produce a sanitizer crash matching the claimed bug class at the commit. | Runs only inside the sandbox; never sees raw report text, only structured fields. |
| **CriticAgent** (M3) | Try to refute the current verdict. | No tools; reads only structured signals. |

---

## Measured results

### Accuracy: 88-report benchmark

88 public curl HackerOne reports: **43 AI slop** (every one listed publicly as AI slop by curl's
maintainer) and **45 confirmed CVEs**. Run on 2026-12-09 with T0 to T2 only (no LLM, no sandbox).

Each label is split by time: the newest 20 % of each label is the **held-out test split**, the 15 %
before it is **dev**, the rest is **train**. Weights and rules are tuned only by looking at train and
dev items. The test split measures how ReproGate does on newer reports it was never tuned for.

```mermaid
xychart-beta
    title "Slop caught vs valid wrongly flagged, by split (%)"
    x-axis ["train: slop caught", "dev: slop caught", "test: slop caught", "train: valid flagged", "dev: valid flagged", "test: valid flagged"]
    y-axis "percent" 0 --> 100
    bar [52, 29, 22, 0, 0, 11]
```

| Split | Reports (slop / valid) | Slop caught | Valid wrongly flagged | Slop sent to a human | Slop missed |
|---|---|---|---|---|---|
| train | 27 / 29 | **14 / 27 (52 %)** | **0 / 29** | 6 | 7 |
| dev | 7 / 7 | 2 / 7 (29 %) | 0 / 7 | 4 | 1 |
| **test (held out)** | 9 / 9 | **2 / 9 (22 %)** | **1 / 9** | 4 | 3 |
| all | 43 / 45 | 18 / 43 (42 %) | 1 / 45 (2.2 %) | 14 | 11 |
| MVP target | | ≥ 80 % ❌ | ≤ 5 % | | |

Confusion matrix, all 88 (rows: label, columns: verdict):

| label ↓ / verdict → | plausible | unfounded | hallucinated | needs_human |
|---|---:|---:|---:|---:|
| real (45) | **34** | 1 | 0 | 10 |
| unfounded slop (38) | 11 | **7** | 7 | 13 |
| hallucinated slop (5) | 0 | 1 | **3** | 1 |

```mermaid
pie showData
    title "43 slop reports: verdicts (T0 to T2 only)"
    "caught (unfounded / hallucinated)" : 18
    "needs_human" : 14
    "plausible (missed)" : 11
```

What this shows:

- **ReproGate rarely accuses a real report.** 1 of 45 real CVE reports was called slop. 10 more went
  to `needs_human`, which costs a maintainer time but harms no one.
- **Cheap tiers alone catch about half of older slop, and only a fifth of the newest.** Recent slop
  quotes real code correctly and claims a bug that is not there. Proving that needs reasoning about the
  code (T3) or running it (T4). This is the main open problem, and the numbers say so.
- **The 17-report seed was misleading.** It showed 0/7 valid flagged. At 88 reports the same code
  flagged 5/45 (11 %). Three root causes were found on train items and fixed on principle, not
  per-report: valid items now target the commit just before the fix, shell environment variables are
  no longer treated as code symbols, and a report is never called slop unless something about its
  claim was actually checked (source references, a model assessment, or the sandbox).

Reproduce: `make bench-run` (all items) or `go run ./bench/cmd/run --split test`.

### Latency

Machine: 8 cores, shared and under load (load average ~8), 2 build/index threads. curl repository:
4009 files, 14.5 k symbols. Measured 2026-12-05 after the security review's work budgets were added.

```mermaid
xychart-beta
    title "CLI latency per report, warm cache (ms)"
    x-axis ["T0 rules", "T1 grounding", "T2 style", "total"]
    y-axis "milliseconds" 0 --> 90
    bar [8.3, 52.4, 4.8, 66.2]
    line [9.1, 62.1, 5.7, 76.3]
```

*(bars: p50, line: p95)*

| Step | p50 | p95 | Source |
|---|---|---|---|
| symbol lookup, found | 0.24 µs | n/a | `cargo bench -p indexer` |
| symbol lookup, not found + nearest candidates | 238 µs | 260 µs | 〃 |
| 30-reference batch (10 invented) | n/a | 2.5 ms | 〃 |
| extract references from a report | ~25 µs | n/a | 〃 |
| index load from disk cache | 18 ms | n/a | 〃 |
| cold index build, curl | 1.1–1.6 s | n/a | 〃 |
| CLI T0 / T1 / T2 per report | 8 / 52 / 5 ms | 9 / 62 / 6 ms | bench runner |
| CLI total per report | 66 ms | 76 ms | 〃 |
| throughput, 2 workers | 15.4 reports/s | n/a | 〃 |
| sandbox run, cold (create + start + exec) | 538 ms | 855 ms | `RG_SANDBOX_BENCH`, 2026-12-09, load ~4 |
| sandbox run, warm pool (exec into a ready container) | 144–171 ms | 177–227 ms | 〃, 3 runs of n=20; target 300 ms ✅ |
| cold clone of curl (blobless) | 95–129 s | n/a | measured separately, never mixed into tier latency |

T1 dominates because the CLI starts a fresh engine for every report: it loads the index from disk and
sets up a gRPC connection. Resolving the references themselves takes about 2 ms. A long-running engine
(M4) removes that cost.

---

## What is built and what is missing

| Area | State |
|---|---|
| T0 rules, simhash dedup | ✅ built, tested |
| T1 tree-sitter index, reference resolution, on-disk cache | ✅ built, benchmarked |
| T2 style model | ✅ `heuristic-v1` (hand-weighted). Trained ONNX model is M5. |
| Fusion + TriageAgent + agent trace | ✅ built, tested |
| Repo cache (mirror + worktree, SSRF guard, branch-reachable commits only) | ✅ built, reviewed |
| `llm-router` + T3 | ⚠️ built and tested with mocks only; **never run against a live model** |
| Sandbox runtime (hardened Docker, sanitizer parser, single-use warm pool) | ✅ built and smoke-tested; pooled run p95 ≤ 227 ms |
| T4 in the pipeline (build project with ASan, run PoC) | ❌ not wired; the tool is registered but disabled |
| ReproAgent, CriticAgent | ❌ designed only |
| Benchmark of 40+ reports | ✅ 88 (curl only), with train/dev/test splits |
| Trained ML classifier (`ml/`) | ❌ M5; `ml/` holds only the plan |
| GitHub App, intake, notifier, `docker compose up` | ❌ M4 |
| gVisor / Firecracker runtimes | ❌ later |

### Roadmap

| Milestone | Scope | State |
|---|---|---|
| M1 | `reprogate triage` runs T0 to T2 locally → JSON verdict + latency | ✅ done |
| M2 | Sandbox reproduces ≥ 3 real disclosed C bugs (ASan); T3 live | 🚧 in progress |
| M3 | Benchmark ≥ 40 labeled reports; CriticAgent | 🚧 bench done (88); CriticAgent planned |
| M4 | GitHub App comments on a private vulnerability report; full stack via `docker compose up` | planned |
| M5 | Small slop classifier trained and served; with/without-LLM comparison | planned |

---

## Architecture

Go runs the services and the CLI. Rust runs the hot path (extraction, indexing, classification).
They talk over gRPC on a Unix socket, with `proto/` as the contract.

```mermaid
flowchart TB
    subgraph go["Go"]
        CLI["cmd/reprogate<br/>CLI"]
        TA["pkg/triage<br/>TriageAgent"]
        AG["pkg/agent<br/>goal / planner / budget / trace"]
        RC["services/repo-cache<br/>mirror + worktree, SSRF guard"]
        LR["services/llm-router<br/>fallback chain, budget, cache"]
        SB["services/sandbox<br/>hardened docker, sanitizer parser"]
        VD["services/verdict<br/>fusion"]
    end
    subgraph rust["Rust engine (one process)"]
        EX["extractor<br/>refs, rules, simhash"]
        IX["indexer<br/>tree-sitter, name search, cache"]
        CL["classifier<br/>heuristic-v1 (ONNX later)"]
    end
    CLI --> TA --> AG
    TA --> RC & LR & SB & VD
    TA <-->|gRPC over UDS| EX & IX & CL
    RC --> GH[("git hosts<br/>https / ssh only")]
    LR --> LLM[("Ollama · vLLM ·<br/>OpenAI-compatible · Anthropic")]
    SB --> DK[("docker<br/>--network none")]
```

More detail: [docs/architecture.md](docs/architecture.md) and
[docs/agents/product-agents.md](docs/agents/product-agents.md).

---

## Security model

Report text and PoCs are hostile input. The main rules:

- **No tool-using agent sees raw report text.** T3 has no tools. The report is wrapped in random-nonce
  delimiters, stripped of control and bidi characters, and capped at 16 KiB. Instructions aimed at the
  model become a (weak) slop signal.
- **The sandbox has nothing to steal:** no network, no secrets, read-only root, `nobody` user, all
  capabilities dropped, pid/memory/CPU limits, killed on timeout. Warm-pool containers are single-use:
  each is destroyed after one run, so nothing carries over between reports.
- **Repository fetches are constrained:** https/ssh only, no private IPs, and only commits reachable
  from a branch of the named repository. This blocks commits pushed to a fork but served under the
  upstream name.
- **The index never follows symlinks or leaves the worktree.** Name search has work budgets so a
  malicious repository cannot burn CPU.

An adversarial review found and fixed 9 issues before the first push. Open risks, such as DNS rebinding
and the missing repository size cap, are tracked in [docs/threat-model.md](docs/threat-model.md).

---

## Quickstart

Requirements: Go ≥ 1.27, Rust (edition 2024), `protoc`, `git`, and Docker for the sandbox.

```sh
source scripts/env.sh       # build caches go to ~/.cache/claude-build/reprogate
make build                  # Rust engine (release) + Go CLI into ./bin
make m1-demo                # synthetic slop report vs curl 8.11.0 → JSON verdict + evidence
./bin/reprogate triage report.md \
    --repo https://github.com/curl/curl --commit <sha> --pretty
```

Optional T3 (LLM opinion): copy `deploy/llm.example.yaml`, point it at your Ollama or API endpoint
(API keys come from environment variables), and add `--llm-config your.yaml`.

Run the tests and benchmarks:

```sh
make test                   # cargo test + clippy, go test -race + vet
make bench                  # cargo bench for indexer and extractor
make bench-run              # full benchmark → bench/out/<date>.md
```

---

## Repository layout

```text
proto/          protobuf contracts (buf); generated Go code in gen/go
crates/         Rust: common, extractor, indexer, classifier, engine
pkg/agent       goal-driven agent runtime (goal, planner, budget, trace)
pkg/triage      TriageAgent and the T0 to T4 tools
services/       Go: repo-cache, llm-router, sandbox, verdict (gateway/intake/notifier in M4)
cmd/reprogate   CLI
bench/          labeled dataset + runner
ml/             training plan for the M5 classifier (Python, not built yet)
deploy/         sandbox image, example LLM config, docker-compose skeleton
docs/           architecture, threat model, agent goals and status
tests/          adversarial suite (prompt injection, hostile repositories)
```

---

## License

Apache-2.0, see [LICENSE](LICENSE). The benchmark report texts in `bench/data/reports/` are third-party
content from publicly disclosed curl HackerOne reports; see [ATTRIBUTION.md](bench/data/reports/ATTRIBUTION.md).
