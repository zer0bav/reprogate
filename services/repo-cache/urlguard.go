package repocache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// ErrRejectedURL is returned for repo URLs that fail the SSRF guard.
var ErrRejectedURL = errors.New("repo url rejected")

// RepoURL is a validated, normalized repository location.
type RepoURL struct {
	Scheme string // "https" or "ssh"
	Host   string // lower case, no port
	Port   string
	Path   string // "/owner/repo" without trailing ".git" or "/"
	// Clone is the exact string passed to git.
	Clone string
}

// Key is a stable cache key for the repo. A non-default port is part of the
// identity: whoever runs a server on host:8443 must not fill the cache entry
// that host:443 later reads.
func (r RepoURL) Key() string {
	host := r.Host
	if r.Port != "" {
		host = net.JoinHostPort(r.Host, r.Port)
	}
	sum := sha256.Sum256([]byte(r.Scheme + "://" + host + r.Path))
	return hex.EncodeToString(sum[:8])
}

// Resolver looks up host addresses; net.DefaultResolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Guard validates repo URLs. AllowHosts, when non-empty, is an exact host
// allowlist (e.g. github.com, gitlab.com); private networks are always refused
// unless AllowPrivate is set (tests, air-gapped installs with an internal forge).
type Guard struct {
	AllowHosts   []string
	AllowPrivate bool
	Resolver     Resolver
}

var (
	scpLike   = regexp.MustCompile(`^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):([A-Za-z0-9._/-]+)$`)
	hostRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	pathSegRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// Validate parses and checks raw, resolving the host to refuse internal targets.
// DNS rebinding between this check and git's own lookup is mitigated by also
// running git with protocol restrictions; full pinning needs a fetch proxy (M4).
func (g Guard) Validate(ctx context.Context, raw string) (RepoURL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n\x00\\") {
		return RepoURL{}, fmt.Errorf("%w: empty, too long or contains forbidden characters", ErrRejectedURL)
	}
	// git treats a leading '-' as an option (CVE-2017-1000117 class).
	if strings.HasPrefix(raw, "-") {
		return RepoURL{}, fmt.Errorf("%w: leading dash", ErrRejectedURL)
	}

	var r RepoURL
	if m := scpLike.FindStringSubmatch(raw); m != nil {
		r = RepoURL{Scheme: "ssh", Host: strings.ToLower(m[2]), Path: "/" + m[3]}
	} else {
		u, err := url.Parse(raw)
		if err != nil {
			return RepoURL{}, fmt.Errorf("%w: %v", ErrRejectedURL, err)
		}
		switch u.Scheme {
		case "https", "ssh":
		default:
			return RepoURL{}, fmt.Errorf("%w: scheme %q not allowed (https, ssh only)", ErrRejectedURL, u.Scheme)
		}
		if u.User != nil && u.Scheme == "https" {
			return RepoURL{}, fmt.Errorf("%w: credentials in URL", ErrRejectedURL)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return RepoURL{}, fmt.Errorf("%w: query or fragment", ErrRejectedURL)
		}
		r = RepoURL{Scheme: u.Scheme, Host: strings.ToLower(u.Hostname()), Port: u.Port(), Path: u.EscapedPath()}
	}

	if !hostRe.MatchString(r.Host) {
		// Also rejects IP literals: repos must be named hosts.
		return RepoURL{}, fmt.Errorf("%w: host %q is not a DNS name", ErrRejectedURL, r.Host)
	}
	if len(g.AllowHosts) > 0 && !contains(g.AllowHosts, r.Host) {
		return RepoURL{}, fmt.Errorf("%w: host %q not in allowlist", ErrRejectedURL, r.Host)
	}
	path, err := cleanRepoPath(r.Path)
	if err != nil {
		return RepoURL{}, err
	}
	r.Path = path

	if !g.AllowPrivate {
		res := g.Resolver
		if res == nil {
			res = net.DefaultResolver
		}
		addrs, err := res.LookupNetIP(ctx, "ip", r.Host)
		if err != nil {
			return RepoURL{}, fmt.Errorf("%w: resolve %s: %v", ErrRejectedURL, r.Host, err)
		}
		if len(addrs) == 0 {
			return RepoURL{}, fmt.Errorf("%w: %s has no addresses", ErrRejectedURL, r.Host)
		}
		for _, a := range addrs {
			if !isPublic(a) {
				return RepoURL{}, fmt.Errorf("%w: %s resolves to non-public address %s", ErrRejectedURL, r.Host, a)
			}
		}
	}

	hostport := r.Host
	if r.Port != "" {
		hostport = net.JoinHostPort(r.Host, r.Port)
	}
	if r.Scheme == "https" {
		r.Clone = "https://" + hostport + r.Path + ".git"
	} else {
		r.Clone = "ssh://git@" + hostport + r.Path + ".git"
	}
	return r, nil
}

func cleanRepoPath(p string) (string, error) {
	p = strings.TrimSuffix(strings.TrimSuffix(p, "/"), ".git")
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(segs) < 2 || len(segs) > 6 {
		return "", fmt.Errorf("%w: path %q must look like /owner/repo", ErrRejectedURL, p)
	}
	for _, s := range segs {
		if s == "." || s == ".." || !pathSegRe.MatchString(s) || strings.HasPrefix(s, "-") {
			return "", fmt.Errorf("%w: bad path segment %q", ErrRejectedURL, s)
		}
	}
	return "/" + strings.Join(segs, "/"), nil
}

func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Ranges netip does not classify as private but that are not the public internet.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT (also Tailscale)
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can reach IPv4 internals
	netip.MustParsePrefix("2001:db8::/32"),
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
