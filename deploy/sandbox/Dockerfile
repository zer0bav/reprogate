# ReproGate sandbox image: toolchain for building C projects with sanitizers
# and running PoCs. Network is available only while building this image;
# containers started from it run with --network none (services/sandbox).
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        clang llvm lld make cmake autoconf automake libtool pkg-config \
        libssl-dev zlib1g-dev libpsl-dev libnghttp2-dev \
        python3 perl ca-certificates file \
    && rm -rf /var/lib/apt/lists/*
# Sanitizer runtimes (ASan/UBSan/MSan/TSan) for Debian's clang.
RUN apt-get update && apt-get install -y --no-install-recommends libclang-rt-14-dev \
    && rm -rf /var/lib/apt/lists/*

ENV CC=clang CXX=clang++ \
    ASAN_OPTIONS=abort_on_error=0:detect_leaks=0:symbolize=1:allocator_may_return_null=1 \
    UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0 \
    ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer

# Unprivileged default; the runner forces --user 65534:65534 anyway.
USER 65534:65534
WORKDIR /work
