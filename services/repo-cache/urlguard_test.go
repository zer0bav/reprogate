package repocache

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type fakeResolver map[string][]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, s := range ips {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

var res = fakeResolver{
	"github.com":        {"140.82.121.4"},
	"evil.example.com":  {"140.82.121.4", "10.0.0.5"},
	"meta.example.com":  {"169.254.169.254"},
	"v6.example.com":    {"::ffff:127.0.0.1"},
	"cgnat.example.com": {"100.100.1.1"},
}

func TestGuardAccepts(t *testing.T) {
	g := Guard{Resolver: res}
	cases := map[string]string{
		"https://github.com/curl/curl":     "https://github.com/curl/curl.git",
		"https://github.com/curl/curl.git": "https://github.com/curl/curl.git",
		"https://GitHub.com/curl/curl/":    "https://github.com/curl/curl.git",
		"git@github.com:curl/curl.git":     "ssh://git@github.com/curl/curl.git",
		"ssh://git@github.com/curl/curl":   "ssh://git@github.com/curl/curl.git",
	}
	for in, want := range cases {
		r, err := g.Validate(context.Background(), in)
		if err != nil {
			t.Errorf("%s: unexpected error %v", in, err)
			continue
		}
		if r.Clone != want {
			t.Errorf("%s: clone = %s, want %s", in, r.Clone, want)
		}
	}
	a, _ := g.Validate(context.Background(), "https://github.com/curl/curl")
	b, _ := g.Validate(context.Background(), "https://github.com/curl/curl.git/")
	if a.Key() == "" || a.Key() != b.Key() {
		t.Fatalf("key not stable across spellings: %q vs %q", a.Key(), b.Key())
	}
}

func TestGuardRejects(t *testing.T) {
	g := Guard{Resolver: res}
	bad := []string{
		"",
		"file:///etc/passwd",
		"/home/user/repo",
		"../repo",
		"http://github.com/curl/curl",
		"git://github.com/curl/curl",
		"ext::sh -c touch% /tmp/pwned",
		"-uhelp@github.com:curl/curl",
		"ssh://-oProxyCommand=id/curl/curl",
		"https://user:pass@github.com/curl/curl",
		"https://127.0.0.1/curl/curl",
		"https://[::1]/curl/curl",
		"https://localhost/curl/curl",
		"https://evil.example.com/a/b",
		"https://meta.example.com/a/b",
		"https://v6.example.com/a/b",
		"https://cgnat.example.com/a/b",
		"https://unknown.example.com/a/b",
		"https://github.com/curl",
		"https://github.com/curl/../../x",
		"https://github.com/curl/curl?x=1",
		"https://github.com/curl/curl#frag",
		"https://github.com/curl/-curl",
		"https://github.com/curl/cu rl",
	}
	for _, in := range bad {
		if _, err := g.Validate(context.Background(), in); !errors.Is(err, ErrRejectedURL) {
			t.Errorf("%q: want ErrRejectedURL, got %v", in, err)
		}
	}
}

func TestGuardAllowlist(t *testing.T) {
	g := Guard{Resolver: res, AllowHosts: []string{"gitlab.com"}}
	if _, err := g.Validate(context.Background(), "https://github.com/curl/curl"); !errors.Is(err, ErrRejectedURL) {
		t.Fatalf("allowlist not enforced: %v", err)
	}
}
