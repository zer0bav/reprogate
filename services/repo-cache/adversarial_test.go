package repocache

// Adversarial tests (agent F). Every test here starts from a concrete hostile
// input. Fixture repos are local; the URL guard is bypassed explicitly through
// the unexported checkout() and file:// is enabled only via Cache.testConfig.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// upstream builds a repo with one commit on main ("victim" project) and one
// commit that exists in the object store but on no branch. That is what a
// GitHub fork network looks like from the parent repo: a commit pushed to an
// attacker's fork is served by the parent when asked for by SHA (CFOR).
func upstream(t *testing.T) (url, onMain, dangling string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := filepath.Join(t.TempDir(), "up")
	if err := os.MkdirAll(filepath.Join(dir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init", "-q", "-b", "main")
	runGit(t, dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	runGit(t, dir, "config", "uploadpack.allowFilter", "true")
	must(t, os.WriteFile(filepath.Join(dir, "lib", "real.c"), []byte("int real_fn(void) { return 0; }\n"), 0o644))
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "real")
	onMain = runGit(t, dir, "rev-parse", "HEAD")

	// The attacker's "fork" commit: adds the function their report invents.
	must(t, os.WriteFile(filepath.Join(dir, "lib", "invented.c"), []byte("int Curl_invented_overflow(char *p) { return 1; }\n"), 0o644))
	runGit(t, dir, "add", ".")
	tree := runGit(t, dir, "write-tree")
	dangling = runGit(t, dir, "commit-tree", tree, "-p", onMain, "-m", "fork commit")
	runGit(t, dir, "reset", "-q", "--hard", onMain)
	return "file://" + dir, onMain, dangling
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testCache(t *testing.T) *Cache {
	return &Cache{Root: filepath.Join(t.TempDir(), "cache"), testConfig: []string{"-c", "protocol.file.allow=always"}}
}

// F-01: a reporter cites github.com/<victim>/<repo> at a commit that only
// exists in their fork. Before the fix the commit was fetched by SHA and the
// report was grounded against attacker-written code.
func TestCheckoutRefusesCommitNotOnAnyUpstreamBranch(t *testing.T) {
	url, onMain, dangling := upstream(t)
	c := testCache(t)
	u := RepoURL{Scheme: "https", Host: "example.com", Path: "/victim/repo", Clone: url}

	co, err := c.checkout(context.Background(), u, onMain)
	if err != nil {
		t.Fatalf("commit on main must check out: %v", err)
	}
	if _, err := os.Stat(filepath.Join(co.WorktreePath, "lib", "real.c")); err != nil {
		t.Fatalf("worktree content missing: %v", err)
	}

	co, err = c.checkout(context.Background(), u, dangling)
	if err == nil {
		t.Fatalf("fork-network commit %s accepted; worktree %s grounds the report on attacker code", dangling, co.WorktreePath)
	}
	// The object may already sit in the mirror (an earlier fetch by SHA, a lazy
	// partial-clone fetch, a shared object store): existence is not enough.
	mirror := filepath.Join(c.Root, "mirrors", u.Key()+".git")
	runGit(t, mirror, "-c", "protocol.file.allow=always", "fetch", "-q", "origin", dangling)
	if _, err := c.checkout(context.Background(), u, dangling); !errors.Is(err, ErrUnreachableCommit) {
		t.Fatalf("object present in mirror: want ErrUnreachableCommit, got %v", err)
	}
	if _, err := c.checkout(context.Background(), u, dangling[:12]); !errors.Is(err, ErrUnreachableCommit) {
		t.Fatalf("short SHA: want ErrUnreachableCommit, got %v", err)
	}
}

// Hostile repo content during worktree add: symlinks stay plain files,
// .gitattributes filters without a configured driver are inert.
func TestWorktreeOfHostileRepoIsInert(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := filepath.Join(t.TempDir(), "evil")
	must(t, os.MkdirAll(filepath.Join(dir, "lib"), 0o755))
	runGit(t, dir, "init", "-q", "-b", "main")
	must(t, os.Symlink("/etc/passwd", filepath.Join(dir, "lib", "passwd.c")))
	must(t, os.Symlink("/", filepath.Join(dir, "rootdir")))
	must(t, os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.c filter=lfs diff=lfs merge=lfs\n*.h filter=evil\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "lib", "x.h"), []byte("plain\n"), 0o644))
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "evil")
	sha := runGit(t, dir, "rev-parse", "HEAD")

	c := testCache(t)
	co, err := c.checkout(context.Background(), RepoURL{Scheme: "https", Host: "example.com", Path: "/e/vil", Clone: "file://" + dir}, sha)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"lib/passwd.c", "rootdir"} {
		st, err := os.Lstat(filepath.Join(co.WorktreePath, p))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			t.Fatalf("%s checked out as %v, want a regular file (core.symlinks=false)", p, st.Mode())
		}
	}
	if b, _ := os.ReadFile(filepath.Join(co.WorktreePath, "lib", "x.h")); string(b) != "plain\n" {
		t.Fatalf("filter ran on checkout: %q", b)
	}
}

// fakeGit writes an executable script standing in for git.
func fakeGit(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "git")
	must(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return p
}

// F-04: a hostile git server controls text git prints to stderr (ERR pkt-lines,
// "remote:" sideband). That text ended up verbatim in the error the CLI prints
// to the operator's terminal: escape sequences could retitle, recolor or hide
// output, or (on some terminals) inject input.
func TestGitErrorsStripTerminalEscapes(t *testing.T) {
	c := &Cache{Root: t.TempDir(), Git: fakeGit(t, `printf 'fatal: remote error: \033]0;owned\007\033[2J\033[31mclean\233J\n' >&2; exit 128`)}
	_, err := c.git(context.Background(), "", time.Minute, "fetch")
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	for _, bad := range []string{"\x1b", "\x07", "\u009b"} {
		if strings.Contains(msg, bad) {
			t.Fatalf("git stderr passed through unsanitized: %q", msg)
		}
	}
	if !strings.Contains(msg, "clean") {
		t.Fatalf("sanitizer dropped the readable part: %q", msg)
	}
}

// F-08: ssh to a reporter-chosen host must not use the operator's ~/.ssh/config
// (ProxyCommand, ForwardAgent, LocalCommand) or write to ~/.ssh/known_hosts.
func TestSSHIgnoresOperatorConfig(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), "env")
	c := &Cache{Root: filepath.Join(t.TempDir(), "r o'ot"), Git: fakeGit(t, `env > '`+envFile+`'`)}
	if _, err := c.git(context.Background(), "", time.Minute, "version"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(envFile)
	must(t, err)
	var sshCmd string
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "GIT_SSH_COMMAND="); ok {
			sshCmd = v
		}
	}
	for _, want := range []string{"-F /dev/null", "ForwardAgent=no", "UserKnownHostsFile=", "ClearAllForwardings=yes", "PermitLocalCommand=no"} {
		if !strings.Contains(sshCmd, want) {
			t.Errorf("GIT_SSH_COMMAND %q lacks %q", sshCmd, want)
		}
	}
	// The known_hosts path must be quoted for the shell git runs it through.
	if !strings.Contains(sshCmd, `'\''`) {
		t.Errorf("cache root with a quote is not shell-quoted: %q", sshCmd)
	}
}

// F-07: the cache key ignored the port, so a mirror cloned from
// https://host:8443/o/r (anyone running a server on that port) was reused for
// https://host/o/r: verdicts for the real project ran against that content.
func TestRepoKeyIncludesPort(t *testing.T) {
	g := Guard{Resolver: res}
	a, err := g.Validate(context.Background(), "https://github.com/curl/curl")
	must(t, err)
	b, err := g.Validate(context.Background(), "https://github.com:8443/curl/curl")
	must(t, err)
	if a.Key() == b.Key() {
		t.Fatalf("same cache key %s for different ports", a.Key())
	}
	c, err := g.Validate(context.Background(), "ssh://git@github.com:2222/curl/curl")
	must(t, err)
	d, err := g.Validate(context.Background(), "git@github.com:curl/curl")
	must(t, err)
	if c.Key() == d.Key() {
		t.Fatalf("same cache key %s for ssh port 2222 and default", c.Key())
	}
}
