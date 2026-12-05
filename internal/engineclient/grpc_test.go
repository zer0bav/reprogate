package engineclient

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// engineBin finds a built reprogate-engine, or skips the test.
func engineBin(t *testing.T) string {
	t.Helper()
	cands := []string{os.Getenv("RG_ENGINE_BIN")}
	if d := os.Getenv("CARGO_TARGET_DIR"); d != "" {
		cands = append(cands, filepath.Join(d, "release", "reprogate-engine"), filepath.Join(d, "debug", "reprogate-engine"))
	}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	t.Skip("reprogate-engine not built (cargo build -p engine, or set RG_ENGINE_BIN)")
	return ""
}

func TestRealEngineRoundTrip(t *testing.T) {
	bin := engineBin(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	root := t.TempDir()
	wt := filepath.Join(root, "repos", "worktrees", "abcd", "wt")
	must(t, os.MkdirAll(filepath.Join(wt, "lib"), 0o755))
	must(t, os.WriteFile(filepath.Join(wt, "lib", "ws.c"), []byte(
		"static int\nws_decode(struct ws *w, const char *buf, size_t len)\n{\n  return 0;\n}\n"), 0o644))

	proc, err := Spawn(ctx, SpawnOptions{Bin: bin, RunDir: filepath.Join(root, "run"),
		IndexCache: filepath.Join(root, "index"), AllowRoot: filepath.Join(root, "repos")})
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Close()
	eng, err := Connect(ctx, proc)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	body := "The overflow is in `ws_decode()` at lib/ws.c:4 and also in `ws_encode_frame()` (lib/wsx.c). " +
		"Signature: `int ws_decode(struct ws *w, size_t len)`. This could potentially lead to RCE."
	ex, err := eng.Extract(ctx, "ws overflow", body)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.References) == 0 {
		t.Fatal("no references extracted")
	}

	const commit = "0123456789abcdef0123456789abcdef01234567"
	info, err := eng.EnsureIndex(ctx, "abcd", commit, wt)
	if err != nil {
		t.Fatal(err)
	}
	if info.Files != 1 || info.Symbols == 0 || info.CacheHit {
		t.Fatalf("index info: %+v", info)
	}
	again, err := eng.EnsureIndex(ctx, "abcd", commit, wt)
	if err != nil || !again.CacheHit {
		t.Fatalf("second EnsureIndex: %+v %v", again, err)
	}

	refs, err := eng.BatchVerify(ctx, info.IndexID, ex.References)
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, r := range refs {
		if r.Resolution == nil {
			t.Fatalf("unresolved %+v", r)
		}
		status[r.Kind+" "+r.Normalized] = r.Resolution.Status
	}
	want := map[string]string{
		"SYMBOL ws_decode":       StatusFound,
		"SYMBOL ws_encode_frame": StatusNotFound,
		"FILE lib/wsx.c":         StatusNotFound,
		"SIGNATURE ws_decode":    StatusMismatch,
	}
	for k, v := range want {
		if status[k] != v {
			t.Errorf("%s: got %q want %q (all: %v)", k, status[k], v, status)
		}
	}

	hits, err := eng.SlopRules(ctx, "ws overflow", body)
	if err != nil || len(hits) == 0 {
		t.Fatalf("slop rules: %v %v", hits, err)
	}
	if h, err := eng.Simhash(ctx, body); err != nil || h == 0 {
		t.Fatalf("simhash: %x %v", h, err)
	}
	sc, err := eng.Score(ctx, "ws overflow", body, refs)
	if err != nil || sc.Model == "" || sc.SlopProbability <= 0 || sc.SlopProbability >= 1 {
		t.Fatalf("score: %+v %v", sc, err)
	}

	// Worktrees outside --allow-root are refused.
	outside := t.TempDir()
	if _, err := eng.EnsureIndex(ctx, "abcd", "1123456789abcdef0123456789abcdef01234567", outside); err == nil {
		t.Fatal("index outside allow-root accepted")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
