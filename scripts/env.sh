# Source this: `source scripts/env.sh`. Keeps all build output on disk, never in /tmp (RAM).
export RG_CACHE="${RG_CACHE:-$HOME/.cache/claude-build/reprogate}"
export PATH="$HOME/.cache/claude-build/toolchains/go/bin:$RG_CACHE/gopath/bin:$PATH"
export GOCACHE="$RG_CACHE/gocache"
export GOMODCACHE="$RG_CACHE/gomod"
export GOPATH="$RG_CACHE/gopath"
export GOTMPDIR="$RG_CACHE/gotmp"
export CARGO_TARGET_DIR="$RG_CACHE/target"
export CARGO_BUILD_JOBS=2
export TMPDIR="$RG_CACHE/tmp"
export RG_REPO_CACHE="$RG_CACHE/repos"
export RG_INDEX_CACHE="$RG_CACHE/index"
mkdir -p "$GOCACHE" "$GOMODCACHE" "$GOPATH" "$GOTMPDIR" "$CARGO_TARGET_DIR" "$TMPDIR" "$RG_REPO_CACHE" "$RG_INDEX_CACHE"
