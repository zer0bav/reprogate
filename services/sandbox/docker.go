package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Docker runs specs with the docker CLI, hardened:
// no network, read-only rootfs, nobody user, all capabilities dropped,
// no-new-privileges, default seccomp, pid/memory/cpu caps, no core dumps.
type Docker struct {
	Bin string // docker binary; "" = "docker"
	// User inside the container. Default 65534:65534 (nobody).
	User string
	// TailBytes of stdout/stderr kept; default 64 KiB.
	TailBytes int
}

func (d *Docker) Name() string { return "docker" }

var (
	imageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,200}(?::[A-Za-z0-9._-]{1,128})?(?:@sha256:[a-f0-9]{64})?$`)
	envKey  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	labelRe = regexp.MustCompile(`^[a-z0-9-]{0,40}$`)
	userRe  = regexp.MustCompile(`^[0-9]{1,10}(?::[0-9]{1,10})?$`)
)

// Container paths a mount may never cover.
var forbiddenTargets = []string{"/", "/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var/run", "/run"}

func validate(s Spec, user string) error {
	if !imageRe.MatchString(s.Image) {
		return fmt.Errorf("%w: image %q", ErrUnsafeSpec, s.Image)
	}
	if len(s.Cmd) == 0 {
		return fmt.Errorf("%w: empty command", ErrUnsafeSpec)
	}
	if !labelRe.MatchString(s.Label) {
		return fmt.Errorf("%w: label must match [a-z0-9-]{0,40}", ErrUnsafeSpec)
	}
	if !userRe.MatchString(user) || user == "0" || strings.HasPrefix(user, "0:") {
		return fmt.Errorf("%w: user must be a non-root numeric uid[:gid]", ErrUnsafeSpec)
	}
	if s.Workdir != "" && !path.IsAbs(s.Workdir) {
		return fmt.Errorf("%w: workdir must be absolute", ErrUnsafeSpec)
	}
	for _, m := range s.Mounts {
		if !filepath.IsAbs(m.Host) || filepath.Clean(m.Host) != m.Host {
			return fmt.Errorf("%w: mount host path must be absolute and clean: %q", ErrUnsafeSpec, m.Host)
		}
		if strings.ContainsAny(m.Host+m.Container, ",=\n") {
			return fmt.Errorf("%w: mount path contains , = or newline", ErrUnsafeSpec)
		}
		if m.Host == "/" || m.Host == "/var/run/docker.sock" || strings.HasPrefix(m.Host, "/var/run/docker") || strings.HasPrefix(m.Host, "/run/docker") {
			return fmt.Errorf("%w: refusing to mount %q", ErrUnsafeSpec, m.Host)
		}
		c := path.Clean(m.Container)
		if !path.IsAbs(c) || c != m.Container {
			return fmt.Errorf("%w: mount target must be absolute and clean", ErrUnsafeSpec)
		}
		for _, f := range forbiddenTargets {
			if c == f || (f != "/" && strings.HasPrefix(c, f+"/")) {
				return fmt.Errorf("%w: mount target %q not allowed", ErrUnsafeSpec, c)
			}
		}
	}
	for k := range s.Env {
		if !envKey.MatchString(k) {
			return fmt.Errorf("%w: env key %q", ErrUnsafeSpec, k)
		}
	}
	return nil
}

// args builds the `docker create` arguments (exported to tests via the same package).
func (d *Docker) args(s Spec, name string) ([]string, error) {
	user := d.User
	if user == "" {
		user = "65534:65534"
	}
	if err := validate(s, user); err != nil {
		return nil, err
	}
	l := s.Limits
	if l.MemoryMB <= 0 {
		l.MemoryMB = DefaultLimits.MemoryMB
	}
	if l.CPUs <= 0 {
		l.CPUs = DefaultLimits.CPUs
	}
	if l.Pids <= 0 {
		l.Pids = DefaultLimits.Pids
	}
	if l.TmpMB <= 0 {
		l.TmpMB = DefaultLimits.TmpMB
	}
	a := []string{
		"create", "--name", name,
		"--network", "none",
		"--read-only",
		"--tmpfs", fmt.Sprintf("/tmp:rw,nosuid,nodev,size=%dm", l.TmpMB),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", user,
		"--pids-limit", strconv.Itoa(l.Pids),
		"--memory", fmt.Sprintf("%dm", l.MemoryMB),
		"--memory-swap", fmt.Sprintf("%dm", l.MemoryMB),
		"--cpus", strconv.FormatFloat(l.CPUs, 'f', 2, 64),
		"--ulimit", "core=0",
		"--ulimit", "nofile=1024:1024",
		"--ipc", "private",
		"--cgroupns", "private",
		"--init",
		"--log-driver", "none",
		"--label", "reprogate.sandbox=1",
	}
	if s.Workdir != "" {
		a = append(a, "--workdir", s.Workdir)
	}
	for _, m := range s.Mounts {
		opt := fmt.Sprintf("type=bind,src=%s,dst=%s,bind-propagation=rprivate", m.Host, m.Container)
		if !m.Writable {
			opt += ",readonly"
		}
		a = append(a, "--mount", opt)
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a = append(a, "--env", k+"="+s.Env[k])
	}
	a = append(a, "--", s.Image)
	return append(a, s.Cmd...), nil
}

func randName(label string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	if label == "" {
		label = "run"
	}
	return "rg-" + label + "-" + hex.EncodeToString(b)
}

// Run creates, starts (attached), inspects and removes one container.
func (d *Docker) Run(ctx context.Context, s Spec) (Result, error) {
	bin := d.Bin
	if bin == "" {
		bin = "docker"
	}
	if len(s.Files) > 0 {
		return Result{}, fmt.Errorf("%w: Files need a Pool", ErrUnsafeSpec)
	}
	name := randName(s.Label)
	args, err := d.args(s, name)
	if err != nil {
		return Result{}, err
	}
	wall := s.Limits.Wall
	if wall <= 0 {
		wall = DefaultLimits.Wall
	}
	// Always remove the container, even if the caller's context is gone.
	defer func() {
		_ = exec.Command(bin, "rm", "-f", name).Run()
	}()
	if out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput(); err != nil {
		return Result{}, fmt.Errorf("docker create: %v: %s", err, tail(string(out), 300))
	}

	tb := d.TailBytes
	if tb <= 0 {
		tb = 64 << 10
	}
	stdout, stderr := &tailBuf{max: tb}, &tailBuf{max: tb}
	runCtx, cancel := context.WithTimeout(ctx, wall)
	defer cancel()
	cmd := exec.Command(bin, "start", "--attach", name)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	res := Result{}
	select {
	case <-done:
	case <-runCtx.Done():
		// Killing the CLI is not enough: the container keeps running.
		_ = exec.Command(bin, "kill", name).Run()
		<-done
		res.TimedOut = true
	}
	res.Duration = time.Since(start)
	res.Stdout, res.Stderr = stdout.String(), stderr.String()

	out, err := exec.Command(bin, "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", name).Output()
	if err != nil {
		return res, fmt.Errorf("docker inspect: %w", err)
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return res, errors.New("docker inspect: unexpected output")
	}
	res.ExitCode, _ = strconv.Atoi(f[0])
	res.OOMKilled = f[1] == "true"
	if res.ExitCode > 128 && res.ExitCode < 128+65 {
		res.Signal = res.ExitCode - 128
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	return res, nil
}

// tailBuf keeps the last max bytes written.
type tailBuf struct {
	mu  sync.Mutex
	max int
	buf []byte
	cut bool
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
		t.cut = true
	}
	return len(p), nil
}

func (t *tailBuf) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cut {
		return "[... earlier output truncated]\n" + strings.ToValidUTF8(string(t.buf), "�")
	}
	return strings.ToValidUTF8(string(t.buf), "�")
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
