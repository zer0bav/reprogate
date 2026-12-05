package repocache

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Cache keeps bare mirrors and per-commit worktrees on disk:
//
//	<Root>/mirrors/<key>.git
//	<Root>/worktrees/<key>/<sha>
//
// Root must be on disk (never /tmp: it is RAM on the dev box).
type Cache struct {
	Root         string
	Guard        Guard
	MaxWorktrees int           // LRU bound; 0 = 64
	FetchTimeout time.Duration // clone/fetch; 0 = 10m
	Git          string        // git binary; "" = "git"

	mu    sync.Mutex
	locks map[string]*sync.Mutex // per repo key

	// testConfig is appended after hardenedConfig (tests enable file:// here).
	testConfig []string
}

// Checkout is the result of preparing a worktree.
type Checkout struct {
	RepoKey      string
	Commit       string // full SHA
	WorktreePath string
	CacheHit     bool
	CloneMS      uint32 // network time (clone or fetch), reported separately from triage
	CheckoutMS   uint32
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// ErrBadCommit is returned when the commit is not a hex SHA. Branch and tag
// names are refused on purpose: a verdict must be pinned to an exact commit.
var ErrBadCommit = errors.New("commit must be a hex SHA")

// ErrUnreachableCommit is returned when the commit exists (or can be fetched)
// but is not reachable from any branch of the named repository.
var ErrUnreachableCommit = errors.New("commit is not reachable from any branch of the repository")

// Checkout validates the URL, ensures the mirror has commit, and returns a
// detached worktree for it.
func (c *Cache) Checkout(ctx context.Context, rawURL, commit string) (Checkout, error) {
	commit = strings.ToLower(strings.TrimSpace(commit))
	if !shaRe.MatchString(commit) {
		return Checkout{}, ErrBadCommit
	}
	u, err := c.Guard.Validate(ctx, rawURL)
	if err != nil {
		return Checkout{}, err
	}
	return c.checkout(ctx, u, commit)
}

// checkout does the work for a validated URL and a syntactically valid commit.
func (c *Cache) checkout(ctx context.Context, u RepoURL, commit string) (Checkout, error) {
	key := u.Key()
	l := c.repoLock(key)
	l.Lock()
	defer l.Unlock()

	out := Checkout{RepoKey: key}
	mirror := filepath.Join(c.Root, "mirrors", key+".git")

	netStart := time.Now()
	if _, err := os.Stat(mirror); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(mirror), 0o750); err != nil {
			return out, err
		}
		// Blobless partial clone: history + trees now, blobs on checkout.
		if _, err := c.git(ctx, "", c.fetchTimeout(), "clone", "--bare", "--filter=blob:none", "--no-tags", "--", u.Clone, mirror); err != nil {
			_ = os.RemoveAll(mirror)
			return out, fmt.Errorf("clone: %w", err)
		}
	}
	// The commit must be reachable from a branch of THIS repository. On GitHub
	// a commit pushed to any fork is served by the parent when asked for by
	// SHA (fork network object sharing), and a partial clone lazily fetches
	// missing objects too, so "the object exists" proves nothing about the
	// project: a reporter could ground a fabricated report on code they wrote.
	full, err := c.resolve(ctx, mirror, commit)
	if err != nil || !c.onBranch(ctx, mirror, full) {
		// Unknown or not (yet) on a branch: refresh branches once, then retry.
		if _, ferr := c.git(ctx, mirror, c.fetchTimeout(), "fetch", "--no-tags", "--filter=blob:none", "origin", "+refs/heads/*:refs/heads/*"); ferr != nil {
			return out, fmt.Errorf("fetch: %w", ferr)
		}
		if full, err = c.resolve(ctx, mirror, commit); err != nil {
			return out, fmt.Errorf("commit %s not found in %s", commit, u.Host+u.Path)
		}
		if !c.onBranch(ctx, mirror, full) {
			return out, fmt.Errorf("%w: %s in %s", ErrUnreachableCommit, full, u.Host+u.Path)
		}
	}
	out.CloneMS = uint32(time.Since(netStart).Milliseconds())
	out.Commit = full

	wt := filepath.Join(c.Root, "worktrees", key, full)
	out.WorktreePath = wt
	coStart := time.Now()
	if st, err := os.Stat(wt); err == nil && st.IsDir() {
		out.CacheHit = true
		now := time.Now()
		_ = os.Chtimes(wt, now, now) // LRU touch
	} else {
		if err := os.MkdirAll(filepath.Dir(wt), 0o750); err != nil {
			return out, err
		}
		_, _ = c.git(ctx, mirror, time.Minute, "worktree", "prune")
		if _, err := c.git(ctx, mirror, c.fetchTimeout(), "worktree", "add", "--detach", "--force", wt, full); err != nil {
			_ = os.RemoveAll(wt)
			return out, fmt.Errorf("worktree add: %w", err)
		}
	}
	out.CheckoutMS = uint32(time.Since(coStart).Milliseconds())

	go c.evict(key) // best effort, outside the hot path
	return out, nil
}

// noLazyFetch keeps local queries local: in a partial clone git would
// otherwise fetch a missing object named by the reporter from the remote.
var noLazyFetch = []string{"GIT_NO_LAZY_FETCH=1"}

func (c *Cache) resolve(ctx context.Context, mirror, commit string) (string, error) {
	b, err := c.run(ctx, mirror, 30*time.Second, noLazyFetch, "rev-parse", "--verify", "--quiet", "--end-of-options", commit+"^{commit}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// onBranch reports whether full is reachable from a local branch head.
func (c *Cache) onBranch(ctx context.Context, mirror, full string) bool {
	if !fullSHARe.MatchString(full) {
		return false
	}
	b, err := c.run(ctx, mirror, time.Minute, noLazyFetch, "for-each-ref", "--count=1", "--format=%(refname)", "--contains", full, "refs/heads/")
	return err == nil && len(bytes.TrimSpace(b)) > 0
}

var fullSHARe = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// evict removes least recently used worktrees beyond MaxWorktrees (all repos).
func (c *Cache) evict(skipKey string) {
	max := c.MaxWorktrees
	if max <= 0 {
		max = 64
	}
	type wt struct {
		key, path string
		mtime     time.Time
	}
	var all []wt
	keys, _ := os.ReadDir(filepath.Join(c.Root, "worktrees"))
	for _, k := range keys {
		shas, _ := os.ReadDir(filepath.Join(c.Root, "worktrees", k.Name()))
		for _, s := range shas {
			p := filepath.Join(c.Root, "worktrees", k.Name(), s.Name())
			if st, err := os.Stat(p); err == nil {
				all = append(all, wt{k.Name(), p, st.ModTime()})
			}
		}
	}
	if len(all) <= max {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].mtime.Before(all[j].mtime) })
	for _, w := range all[:len(all)-max] {
		if w.key == skipKey {
			continue // its lock is held by a caller right now
		}
		l := c.repoLock(w.key)
		if !l.TryLock() {
			continue
		}
		mirror := filepath.Join(c.Root, "mirrors", w.key+".git")
		if _, err := c.git(context.Background(), mirror, time.Minute, "worktree", "remove", "--force", w.path); err != nil {
			_ = os.RemoveAll(w.path)
		}
		l.Unlock()
	}
}

func (c *Cache) repoLock(key string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locks == nil {
		c.locks = map[string]*sync.Mutex{}
	}
	if c.locks[key] == nil {
		c.locks[key] = &sync.Mutex{}
	}
	return c.locks[key]
}

func (c *Cache) fetchTimeout() time.Duration {
	if c.FetchTimeout > 0 {
		return c.FetchTimeout
	}
	return 10 * time.Minute
}

// hardenedConfig is passed on every git invocation. Repos are hostile: no
// hooks, no fsmonitor, no local-file or ext:: transports, no credential prompts.
var hardenedConfig = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "core.symlinks=false",
	"-c", "protocol.allow=never",
	"-c", "protocol.https.allow=always",
	"-c", "protocol.ssh.allow=always",
	"-c", "protocol.file.allow=never",
	"-c", "protocol.ext.allow=never",
	"-c", "transfer.fsckObjects=true",
	"-c", "submodule.recurse=false",
	"-c", "credential.helper=",
	"-c", "http.followRedirects=false",
}

func (c *Cache) git(ctx context.Context, dir string, timeout time.Duration, args ...string) ([]byte, error) {
	return c.run(ctx, dir, timeout, nil, args...)
}

func (c *Cache) run(ctx context.Context, dir string, timeout time.Duration, extraEnv []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	bin := c.Git
	if bin == "" {
		bin = "git"
	}
	full := append(append(append([]string{}, hardenedConfig...), c.testConfig...), args...)
	if dir != "" {
		full = append([]string{"-C", dir}, full...)
	}
	cmd := exec.CommandContext(ctx, bin, full...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + c.Root, // no user ~/.gitconfig
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
		"SSH_ASKPASS=/bin/false",
		// ssh reads ~/.ssh from the passwd entry, not $HOME: -F /dev/null keeps
		// the operator's config (ProxyCommand, ForwardAgent, LocalCommand) away
		// from reporter-chosen hosts, and host keys go to the cache, not ~/.ssh.
		"GIT_SSH_COMMAND=ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=accept-new" +
			" -o UserKnownHostsFile=" + shellQuote(filepath.Join(c.Root, "ssh_known_hosts")) +
			" -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no",
		"GIT_LFS_SKIP_SMUDGE=1",
		"LC_ALL=C",
	}
	cmd.Env = append(cmd.Env, extraEnv...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// stderr carries server-controlled text (ERR packets, "remote:" lines):
		// never let it reach a terminal raw.
		msg := sanitizeTerminal(strings.TrimSpace(stderr.String()), 400)
		return out, fmt.Errorf("git %s: %w: %s", args[0], err, msg)
	}
	return out, nil
}

// sanitizeTerminal replaces control characters (C0, DEL, C1 such as the 8-bit
// CSI U+009B) and invalid UTF-8 with '?', keeps newlines as " | ", and cuts to
// max bytes on a rune boundary.
func sanitizeTerminal(s string, max int) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "?") {
		switch {
		case r == '\n':
			b.WriteString(" | ")
		case unicode.IsControl(r) || r == utf8.RuneError || isBidiControl(r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
		if b.Len() >= max {
			return b.String() + "…"
		}
	}
	return b.String()
}

// isBidiControl reports Unicode bidi overrides/isolates (Trojan Source).
func isBidiControl(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}

// shellQuote quotes s for /bin/sh (git runs GIT_SSH_COMMAND through a shell).
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
