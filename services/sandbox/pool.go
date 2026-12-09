package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Pool keeps a few hardened containers started and idle, so a run only pays
// for `docker exec` instead of create + start (measured on a loaded 8-core
// box: create ~130 ms + start ~230 ms vs exec ~100-145 ms).
//
// Every container is single-use: after one run it is destroyed and a fresh
// one is started in the background. Isolation is the same as the cold path:
// the containers are created by Docker.args with the same flags, and nothing
// from one run is visible to the next.
//
// A pooled container has fixed image, limits and read-only mounts (chosen at
// create time) plus a private, writable /work directory. Specs that need
// anything else fall back to the cold Docker.Run.
type Pool struct {
	d       *Docker
	cfg     PoolConfig
	root    string
	ready   chan *slot
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	live    map[string]*slot // every container this pool owns, ready or in use
	closed  bool
	refill  chan struct{}
	started time.Time
}

// PoolConfig fixes what pooled containers look like.
type PoolConfig struct {
	Image  string
	Size   int     // containers kept ready; default 2
	Limits Limits  // fixed at create time; zero fields use DefaultLimits
	Mounts []Mount // read-only mounts shared by every run (Writable is refused)
	// Root is a host directory for the per-container /work dirs. It is
	// created 0700. Required.
	Root string
	// MaxIdle bounds how long a ready container lives; it also bounds how
	// long a leaked container survives if this process dies. Default 30 min.
	MaxIdle time.Duration
}

// WorkDir is where a pooled run's Files are placed and where it starts.
const WorkDir = "/work"

// MaxFilesBytes caps Spec.Files for one run.
const MaxFilesBytes = 16 << 20

type slot struct {
	name    string
	dir     string // host side of /work
	created time.Time
}

// ErrPoolMismatch is returned by Pool.Exec for specs a pooled container
// cannot serve; Pool.Run falls back to the cold path instead.
var ErrPoolMismatch = errors.New("sandbox: spec does not match the pool")

// NewPool validates the config and starts filling the pool in the background.
func NewPool(d *Docker, cfg PoolConfig) (*Pool, error) {
	if cfg.Size <= 0 {
		cfg.Size = 2
	}
	if cfg.MaxIdle <= 0 {
		cfg.MaxIdle = 30 * time.Minute
	}
	if cfg.Root == "" || !filepath.IsAbs(cfg.Root) {
		return nil, fmt.Errorf("%w: pool root must be an absolute path", ErrUnsafeSpec)
	}
	for _, m := range cfg.Mounts {
		if m.Writable {
			return nil, fmt.Errorf("%w: pool mounts must be read-only", ErrUnsafeSpec)
		}
		if m.Container == WorkDir || strings.HasPrefix(m.Container, WorkDir+"/") {
			return nil, fmt.Errorf("%w: pool mount may not cover %s", ErrUnsafeSpec, WorkDir)
		}
	}
	// Validate once with the same rules as a cold run.
	if _, err := d.args(poolCreateSpec(cfg, "/nonexistent-check"), "rg-pool-check"); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Root, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.Root, 0o700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pool{d: d, cfg: cfg, root: cfg.Root, ready: make(chan *slot, cfg.Size), ctx: ctx, cancel: cancel,
		live: map[string]*slot{}, refill: make(chan struct{}, 1), started: time.Now()}
	p.wg.Add(1)
	go p.filler()
	p.kick()
	return p, nil
}

func (p *Pool) Name() string { return "docker-pool" }

func (p *Pool) bin() string {
	if p.d.Bin != "" {
		return p.d.Bin
	}
	return "docker"
}

func poolCreateSpec(cfg PoolConfig, dir string) Spec {
	mounts := append([]Mount{}, cfg.Mounts...)
	mounts = append(mounts, Mount{Host: dir, Container: WorkDir, Writable: true})
	return Spec{
		Image:   cfg.Image,
		Cmd:     []string{"sleep", strconv.Itoa(int(cfg.MaxIdle.Seconds()))},
		Workdir: WorkDir,
		Mounts:  mounts,
		Limits:  cfg.Limits,
		Label:   "pool",
	}
}

func (p *Pool) kick() {
	select {
	case p.refill <- struct{}{}:
	default:
	}
}

// filler keeps len(ready) at Size. One container at a time: starting many
// in parallel only slows the docker daemon down for everyone.
func (p *Pool) filler() {
	defer p.wg.Done()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.refill:
		}
		for len(p.ready) < cap(p.ready) && p.ctx.Err() == nil {
			s, err := p.start(p.ctx)
			if err != nil {
				// Back off; Run falls back to the cold path meanwhile.
				select {
				case <-p.ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
			select {
			case p.ready <- s:
			default:
				p.destroy(s)
			}
		}
	}
}

// start creates and starts one idle container.
func (p *Pool) start(ctx context.Context) (*slot, error) {
	dir, err := os.MkdirTemp(p.root, "slot-")
	if err != nil {
		return nil, err
	}
	// The container user (nobody) must be able to write /work. The parent
	// root is 0700, so no other host user can reach this directory.
	if err := os.Chmod(dir, 0o777); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	name := randName("pool")
	args, err := p.d.args(poolCreateSpec(p.cfg, dir), name)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	// Auto-remove when sleep ends, so a leaked container cleans itself up.
	args = append([]string{"create", "--rm"}, args[1:]...)
	s := &slot{name: name, dir: dir, created: time.Now()}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = os.RemoveAll(dir)
		return nil, errors.New("pool closed")
	}
	p.live[name] = s
	p.mu.Unlock()
	if out, err := exec.CommandContext(ctx, p.bin(), args...).CombinedOutput(); err != nil {
		p.destroy(s)
		return nil, fmt.Errorf("docker create: %v: %s", err, tail(string(out), 300))
	}
	if out, err := exec.CommandContext(ctx, p.bin(), "start", name).CombinedOutput(); err != nil {
		p.destroy(s)
		return nil, fmt.Errorf("docker start: %v: %s", err, tail(string(out), 300))
	}
	return s, nil
}

// destroy removes the container and its /work dir. Files the container
// wrote are owned by its user, so they are deleted from inside first.
func (p *Pool) destroy(s *slot) {
	bin := p.bin()
	_ = exec.Command(bin, "exec", s.name, "find", WorkDir, "-mindepth", "1", "-delete").Run()
	_ = exec.Command(bin, "rm", "-f", s.name).Run()
	_ = os.RemoveAll(s.dir)
	p.mu.Lock()
	delete(p.live, s.name)
	p.mu.Unlock()
}

// acquire returns a ready container, or starts one now if none is ready.
func (p *Pool) acquire(ctx context.Context) (*slot, error) {
	for {
		select {
		case s := <-p.ready:
			p.kick()
			if time.Since(s.created) > p.cfg.MaxIdle-time.Minute {
				go p.destroy(s)
				continue
			}
			return s, nil
		default:
			p.kick()
			return p.start(ctx)
		}
	}
}

// matches reports whether a pooled container can serve s.
func (p *Pool) matches(s Spec) bool {
	if s.Image != "" && s.Image != p.cfg.Image {
		return false
	}
	if len(s.Mounts) > 0 {
		return false
	}
	l := s.Limits
	l.Wall = 0
	return l == (Limits{}) || l == withWall(p.cfg.Limits, 0)
}

func withWall(l Limits, w time.Duration) Limits {
	l.Wall = w
	return l
}

// Run serves s from the pool when it can, and from the cold path otherwise.
func (p *Pool) Run(ctx context.Context, s Spec) (Result, error) {
	if !p.matches(s) {
		if len(s.Files) > 0 {
			return Result{}, fmt.Errorf("%w: Files need a pooled run", ErrPoolMismatch)
		}
		return p.d.Run(ctx, s)
	}
	return p.Exec(ctx, s)
}

// Exec runs s in a pooled container. s.Files are written under /work first.
func (p *Pool) Exec(ctx context.Context, s Spec) (Result, error) {
	if !p.matches(s) {
		return Result{}, ErrPoolMismatch
	}
	s.Image = p.cfg.Image
	if s.Workdir == "" {
		s.Workdir = WorkDir
	}
	user := p.d.User
	if user == "" {
		user = "65534:65534"
	}
	if err := validate(Spec{Image: s.Image, Cmd: s.Cmd, Workdir: s.Workdir, Env: s.Env, Label: s.Label}, user); err != nil {
		return Result{}, err
	}
	if err := checkFiles(s.Files); err != nil {
		return Result{}, err
	}
	wall := s.Limits.Wall
	if wall <= 0 {
		wall = p.cfg.Limits.Wall
	}
	if wall <= 0 {
		wall = DefaultLimits.Wall
	}

	t0 := time.Now()
	sl, err := p.acquire(ctx)
	if err != nil {
		return Result{}, err
	}
	// Single use: always destroyed afterwards, off the caller's critical path.
	defer func() { go p.destroy(sl) }()
	if err := writeFiles(sl.dir, s.Files); err != nil {
		return Result{}, err
	}

	args := []string{"exec", "--user", user, "--workdir", s.Workdir}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--env", k+"="+s.Env[k])
	}
	args = append(args, sl.name)
	args = append(args, s.Cmd...)

	tb := p.d.TailBytes
	if tb <= 0 {
		tb = 64 << 10
	}
	stdout, stderr := &tailBuf{max: tb}, &tailBuf{max: tb}
	runCtx, cancel := context.WithTimeout(ctx, wall)
	defer cancel()
	cmd := exec.Command(p.bin(), args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	res := Result{StartDelay: start.Sub(t0)}
	var waitErr error
	select {
	case waitErr = <-done:
	case <-runCtx.Done():
		// Killing the exec'd process tree means killing the container.
		_ = exec.Command(p.bin(), "kill", sl.name).Run()
		waitErr = <-done
		res.TimedOut = true
	}
	res.Duration = time.Since(start)
	res.Stdout, res.Stderr = stdout.String(), stderr.String()

	var ee *exec.ExitError
	switch {
	case waitErr == nil:
	case errors.As(waitErr, &ee):
		res.ExitCode = ee.ExitCode()
	default:
		return res, waitErr
	}
	if res.ExitCode > 128 && res.ExitCode < 128+65 {
		res.Signal = res.ExitCode - 128
	}
	if out, err := exec.Command(p.bin(), "inspect", "--format", "{{.State.OOMKilled}}", sl.name).Output(); err == nil {
		res.OOMKilled = strings.TrimSpace(string(out)) == "true"
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	return res, nil
}

// checkFiles refuses absolute paths, "..", and oversized input.
func checkFiles(files map[string][]byte) error {
	total := 0
	for name, b := range files {
		total += len(b)
		c := path.Clean(name)
		if name == "" || path.IsAbs(name) || c != name || c == ".." || strings.HasPrefix(c, "../") ||
			strings.ContainsAny(name, "\x00\\") {
			return fmt.Errorf("%w: file name %q", ErrUnsafeSpec, name)
		}
	}
	if total > MaxFilesBytes {
		return fmt.Errorf("%w: files total %d bytes > %d", ErrUnsafeSpec, total, MaxFilesBytes)
	}
	return nil
}

// writeFiles stages files into a fresh slot dir that nothing else has
// touched yet, so there are no symlinks to follow.
func writeFiles(dir string, files map[string][]byte) error {
	for name, b := range files {
		dst := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Ready is how many containers are idle right now.
func (p *Pool) Ready() int { return len(p.ready) }

// Close stops refilling and removes every container the pool owns.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	p.cancel()
	p.wg.Wait()
	for {
		select {
		case s := <-p.ready:
			p.destroy(s)
			continue
		default:
		}
		break
	}
	p.mu.Lock()
	rest := make([]*slot, 0, len(p.live))
	for _, s := range p.live {
		rest = append(rest, s)
	}
	p.mu.Unlock()
	for _, s := range rest {
		p.destroy(s)
	}
	return nil
}
