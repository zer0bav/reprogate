package engineclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Process is a child reprogate-engine serving gRPC on a Unix socket.
type Process struct {
	Socket string
	cmd    *exec.Cmd
	dir    string
	exited chan error
}

// SpawnOptions configures Spawn.
type SpawnOptions struct {
	Bin        string        // path to reprogate-engine; "" = look up in PATH
	RunDir     string        // socket directory (on disk, 0700); "" = $RG_CACHE/run
	IndexCache string        // passed to the engine as --index-cache
	AllowRoot  string        // passed as --allow-root: worktrees must live under it
	Ready      time.Duration // wait for the socket; 0 = 5s
}

const maxSocketPath = 100

// ErrInsecureRunDir is returned when the socket directory is not a real
// directory owned by us with no group/other access.
var ErrInsecureRunDir = errors.New("insecure engine run dir")

// Spawn starts the engine and waits until its socket exists.
func Spawn(ctx context.Context, o SpawnOptions) (*Process, error) {
	bin := o.Bin
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("reprogate-engine"); err != nil {
			return nil, fmt.Errorf("reprogate-engine not found (build it with `make build-rust` or pass --engine-bin): %w", err)
		}
	}
	runDir := o.RunDir
	if runDir == "" {
		base := os.Getenv("RG_CACHE")
		if base == "" {
			home, _ := os.UserHomeDir()
			base = filepath.Join(home, ".cache", "reprogate")
		}
		runDir = filepath.Join(base, "run")
	}
	if err := secureDir(runDir); err != nil {
		return nil, err
	}
	// sun_path is ~108 bytes: fall back to a short runtime dir for deep paths.
	// The socket itself is a zero-byte file, so a tmpfs location costs no RAM.
	if len(filepath.Join(runDir, "engine-0000000000", "engine.sock")) > maxSocketPath {
		short := os.Getenv("XDG_RUNTIME_DIR")
		if short == "" {
			short = os.TempDir()
		}
		runDir = filepath.Join(short, "reprogate")
		if err := secureDir(runDir); err != nil {
			return nil, err
		}
	}
	dir, err := os.MkdirTemp(runDir, "engine-")
	if err != nil {
		return nil, err
	}
	sock := filepath.Join(dir, "engine.sock")

	args := []string{"--uds", sock}
	if o.IndexCache != "" {
		args = append(args, "--index-cache", o.IndexCache)
	}
	if o.AllowRoot != "" {
		args = append(args, "--allow-root", o.AllowRoot)
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = os.Stderr // engine logs go to our stderr, never stdout (JSON)
	cmd.Stderr = os.Stderr
	// Die with the parent.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	p := &Process{Socket: sock, cmd: cmd, dir: dir, exited: make(chan error, 1)}
	go func() { p.exited <- cmd.Wait() }()

	wait := o.Ready
	if wait == 0 {
		wait = 5 * time.Second
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(sock); err == nil {
			return p, nil
		}
		select {
		case err := <-p.exited:
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("engine exited before ready: %v", err)
		case <-deadline.C:
			_ = p.Close()
			return nil, errors.New("engine did not create its socket in time")
		case <-ctx.Done():
			_ = p.Close()
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
}

// secureDir creates dir (0700) if needed and refuses it unless it is a real
// directory (not a symlink) owned by us with no group/other permissions.
// Otherwise another local user who created it first could swap our engine-*
// directory and plant a socket of their own.
func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrInsecureRunDir, dir)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return fmt.Errorf("%w: %s is owned by uid %d", ErrInsecureRunDir, dir, sys.Uid)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %v (want 0700)", ErrInsecureRunDir, dir, st.Mode().Perm())
	}
	return nil
}

// Close stops the engine and removes its socket directory.
func (p *Process) Close() error {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.exited:
		case <-time.After(2 * time.Second):
			_ = p.cmd.Process.Kill()
		}
	}
	return os.RemoveAll(p.dir)
}

// Connect returns a gRPC Engine bound to the spawned process.
func Connect(_ context.Context, p *Process) (Engine, error) {
	sock, err := filepath.Abs(p.Socket)
	if err != nil {
		return nil, err
	}
	return Dial("unix://" + sock)
}
