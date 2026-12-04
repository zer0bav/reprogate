# ml (training only, Python)

Small encoder slop classifier (ModernBERT/DeBERTa-small class) trained on `bench/` + synthetic slop,
exported to ONNX, int8-quantized, served by `crates/classifier` (feature `onnx`). Milestone M5.
Venv lives in `~/.cache/claude-build/reprogate/venv`, never in the repo or /tmp.
