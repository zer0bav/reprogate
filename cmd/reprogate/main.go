// Command reprogate is the CLI and all-in-one binary.
//
//	reprogate triage report.md --repo <url> --commit <sha>
//
// All-in-one mode spawns reprogate-engine (Rust) on a Unix socket, checks out
// the repo via repo-cache, runs the TriageAgent (T0-T2) and prints a JSON
// verdict with per-tier latency and the agent trace. Exit codes: 0 verdict
// printed, 1 runtime error, 2 usage error.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	ec "github.com/reprogate/reprogate/internal/engineclient"
	"github.com/reprogate/reprogate/pkg/triage"
	llmrouter "github.com/reprogate/reprogate/services/llm-router"
	repocache "github.com/reprogate/reprogate/services/repo-cache"
)

// maxReportBytes caps report input; reports are attacker-controlled.
const maxReportBytes = 1 << 20

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "triage":
		os.Exit(cmdTriage(os.Args[2:]))
	case "version":
		fmt.Println("reprogate", triage.Version)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `reprogate: source-grounded triage of vulnerability reports

Usage:
  reprogate triage <report.md|-> [--repo URL --commit SHA] [flags]
  reprogate version

Run "reprogate triage -h" for flags.
`)
}

func cmdTriage(args []string) int {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	repo := fs.String("repo", "", "git URL of the project (https or ssh)")
	commit := fs.String("commit", "", "commit SHA the report targets")
	title := fs.String("title", "", "report title (default: first markdown heading)")
	engineBin := fs.String("engine-bin", "", "path to reprogate-engine (default: PATH)")
	cacheRoot := fs.String("cache", defaultCache(), "cache root for mirrors, worktrees, index, dedup store")
	dedup := fs.Bool("dedup", true, "check and record simhash in the local dedup store")
	tau := fs.Float64("tau", 0.85, "goal confidence for the TriageAgent")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall timeout incl. clone")
	pretty := fs.Bool("pretty", true, "indent JSON output")
	fakeEngine := fs.Bool("fake-engine", false, "use the in-memory fake engine (development only)")
	llmConfig := fs.String("llm-config", "", "LLM router YAML (enables T3; see deploy/llm.example.yaml). Empty = zero-LLM")
	allowPrivate := fs.Bool("allow-private-repo-hosts", false, "allow repo hosts on private networks (internal forges)")

	// Allow flags after the positional argument.
	pos, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "triage: exactly one report file (or -) is required")
		return 2
	}
	if (*repo == "") != (*commit == "") {
		fmt.Fprintln(os.Stderr, "triage: --repo and --commit go together")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	body, err := readReport(pos[0])
	if err != nil {
		return fail(err)
	}
	rep := triage.Report{ID: reportID(body), Title: *title, Body: body}
	if rep.Title == "" {
		rep.Title = firstHeading(body)
	}

	var co *triage.Checkout
	if *repo != "" {
		c := &repocache.Cache{Root: filepath.Join(*cacheRoot, "repos"), Guard: repocache.Guard{AllowPrivate: *allowPrivate}}
		out, err := c.Checkout(ctx, *repo, *commit)
		if err != nil {
			return fail(fmt.Errorf("checkout: %w", err))
		}
		co = &triage.Checkout{RepoKey: out.RepoKey, Commit: out.Commit, WorktreePath: out.WorktreePath,
			CloneMS: out.CloneMS, CheckoutMS: out.CheckoutMS, CacheHit: out.CacheHit}
	}

	var eng ec.Engine
	if *fakeEngine {
		eng = &ec.Fake{Slop: 0.5}
	} else {
		proc, err := ec.Spawn(ctx, ec.SpawnOptions{Bin: *engineBin, RunDir: filepath.Join(*cacheRoot, "run"),
			IndexCache: filepath.Join(*cacheRoot, "index"), AllowRoot: filepath.Join(*cacheRoot, "repos")})
		if err != nil {
			return fail(err)
		}
		defer proc.Close()
		if eng, err = ec.Connect(ctx, proc); err != nil {
			return fail(err)
		}
	}
	defer eng.Close()

	p := &triage.Pipeline{Engine: eng, Tau: *tau}
	if *llmConfig != "" {
		r, err := llmrouter.LoadFile(*llmConfig)
		if err != nil {
			return fail(err)
		}
		p.LLM = r
		// T3 may wait on a slow local model: let the agent use the whole --timeout.
		p.Wall = *timeout
	}
	if *dedup {
		p.Store = &triage.FileStore{Path: filepath.Join(*cacheRoot, "dedup.json")}
		p.AddToStore = true
	}
	res := p.Run(ctx, rep, co)

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(true) // verdict JSON may be rendered in web UIs
	if *pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(res); err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "verdict=%s confidence=%.2f total=%.1fms t0=%.1fms t1=%.1fms t2=%.1fms clone=%dms stop=%s\n",
		res.Verdict, res.Confidence, ms(res.TotalUS), ms(res.LatenciesUS["t0"]), ms(res.LatenciesUS["t1"]),
		ms(res.LatenciesUS["t2"]), res.CloneMS, res.Trace.StopReason)
	return 0
}

func readReport(path string) (string, error) {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxReportBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxReportBytes {
		return "", errors.New("report larger than 1 MiB")
	}
	return strings.ToValidUTF8(string(b), "�"), nil
}

func reportID(body string) string {
	sum := sha256.Sum256([]byte(body))
	return "cli-" + hex.EncodeToString(sum[:8])
}

func firstHeading(body string) string {
	for _, line := range strings.SplitN(body, "\n", 50) {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") {
			t = strings.TrimSpace(strings.TrimLeft(t, "#"))
			if len(t) > 200 {
				cut := 200
				for cut > 0 && !utf8.RuneStart(t[cut]) {
					cut--
				}
				t = t[:cut]
			}
			return t
		}
	}
	return ""
}

// splitPositional separates the first non-flag argument so flags may follow it.
func splitPositional(args []string) (pos, rest []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-":
			pos = append(pos, a)
		case strings.HasPrefix(a, "-"):
			rest = append(rest, a)
			// Flags with a separate value; bool flags use -flag=false form.
			if !strings.Contains(a, "=") && i+1 < len(args) && takesValue(a) {
				rest = append(rest, args[i+1])
				i++
			}
		default:
			pos = append(pos, a)
		}
	}
	return pos, rest
}

func takesValue(flagArg string) bool {
	switch strings.TrimLeft(flagArg, "-") {
	case "repo", "commit", "title", "engine-bin", "cache", "tau", "timeout", "llm-config":
		return true
	}
	return false
}

func defaultCache() string {
	if v := os.Getenv("RG_CACHE"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cache", "reprogate")
}

func ms(us int64) float64 { return float64(us) / 1000 }

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "reprogate:", err)
	return 1
}
