# Goal C: Sandbox control plane (M2)

`services/sandbox`: Runtime interface (Docker first; gVisor `runsc`, Firecracker later). Hardened Docker:
`--network none`, read-only rootfs + tmpfs workdir, non-root, cap-drop ALL, seccomp, pids/mem/cpu/time.
Build detection (Dockerfile, devcontainer, CMake/autotools/Make, cargo, go, npm, pip), ASan/UBSan builds,
ccache layers, warm pool. Evidence parsing (sanitizer reports, signal, exit code, tails) → ReproResult.
Hosts the ReproAgent. Acceptance: ≥ 3 real disclosed curl/C bugs reproduced end to end with ASan crash captured;
warm start p95 < 300 ms measured. Workdirs in `~/.cache/claude-build/reprogate/sandbox`.
