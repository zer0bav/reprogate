package engineclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// F-05: the socket directory may be pre-created by someone else. On the
// XDG_RUNTIME_DIR/TMPDIR fallback ("<tmp>/reprogate") another local user can
// create it first with mode 0777 (or own it); MkdirAll then succeeds silently
// and that user can rename our engine-* directory and plant their own socket,
// so the CLI talks to a fake engine that decides every grounding result.
func TestSpawnRefusesInsecureRunDir(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	shared := filepath.Join(t.TempDir(), "run")
	must(t, os.MkdirAll(shared, 0o755))
	must(t, os.Chmod(shared, 0o777)) // world-writable, not sticky
	_, err := Spawn(ctx, SpawnOptions{Bin: "/bin/false", RunDir: shared, Ready: time.Second})
	if !errors.Is(err, ErrInsecureRunDir) {
		t.Fatalf("world-writable run dir: want ErrInsecureRunDir, got %v", err)
	}

	// A symlink in place of the run dir (pointing at a dir the attacker controls).
	target := filepath.Join(t.TempDir(), "elsewhere")
	must(t, os.MkdirAll(target, 0o700))
	link := filepath.Join(t.TempDir(), "run")
	must(t, os.Symlink(target, link))
	if _, err := Spawn(ctx, SpawnOptions{Bin: "/bin/false", RunDir: link, Ready: time.Second}); !errors.Is(err, ErrInsecureRunDir) {
		t.Fatalf("symlinked run dir: want ErrInsecureRunDir, got %v", err)
	}

	// Fallback path: a deep RunDir forces <XDG_RUNTIME_DIR>/reprogate, which
	// "someone" pre-created world-writable.
	xdg := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(xdg, "reprogate"), 0o755))
	must(t, os.Chmod(filepath.Join(xdg, "reprogate"), 0o777))
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	deep := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	if _, err := Spawn(ctx, SpawnOptions{Bin: "/bin/false", RunDir: deep, Ready: time.Second}); !errors.Is(err, ErrInsecureRunDir) {
		t.Fatalf("insecure fallback dir: want ErrInsecureRunDir, got %v", err)
	}
}
