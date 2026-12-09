# ml: training plan for the T2 classifier (M5, not built yet)

> **Nothing in this directory runs today.** The T2 model in production is `heuristic-v1` in
> [`crates/classifier`](../crates/classifier/src/lib.rs): a hand-weighted logistic model over eight
> text features. It is explained in the main README under
> [T2: the style model](../README.md#t2-the-style-model). This directory holds the plan for replacing it.

## Why not train now

The benchmark has 88 labeled reports (56 train, 14 dev, 18 held-out test), all from one project. Any model trained on that would memorize it, and the benchmark
could no longer measure it honestly. Training starts when `bench/` has a few hundred labeled reports from several projects. The
`split` field in each item already marks the held-out test set, which is never used for tuning.

## Plan

```mermaid
flowchart LR
    B["bench/ labeled reports<br/>(real + slop)"] --> S["split by project and date<br/>train / dev / held-out test"]
    G["synthetic slop<br/>(LLM-written reports about real code)"] --> S
    S --> FT["fine-tune a small encoder<br/>ModernBERT / DeBERTa-small class"]
    FT --> EV{"beats heuristic-v1<br/>on held-out test?"}
    EV -- no --> KEEP["keep heuristic-v1"]
    EV -- yes --> X["export ONNX → int8 quantize"]
    X --> R["crates/classifier --features onnx<br/>(ort, in-process, CPU)"]
```

- **Same interface.** The ONNX model returns the same `slop_probability`, so fusion and its weights do
  not change. Its weight stays at 1.5: style must never outweigh source-code evidence.
- **Split by project and time,** not at random, so the test measures generalization to new projects
  and new slop styles instead of near-copies of training data.
- **Synthetic slop is labeled as synthetic** and reported separately, so the model is not only good
  at detecting our own generator.
- **Report both** precision/recall and the CPU latency per report; the target is a few ms at p95.
- **The with/without-LLM comparison** (M5) runs the full bench with T3 on and off and publishes both.

## Environment

The Python venv lives in `~/.cache/claude-build/reprogate/venv`, never in the repo or `/tmp`.
Training runs only when the machine is idle.
