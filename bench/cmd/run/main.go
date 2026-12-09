// Command run validates the bench dataset and runs `reprogate triage` over it.
//
//	go run ./bench/cmd/run --validate
//	go run ./bench/cmd/run [--bin PATH] [--parallel N] [--timeout D] [--fake-engine]
//
// Default mode first warms the repo cache (one serial run per distinct repo@commit; its
// clone/checkout time is the "cold" number), then runs every item in parallel against the
// warm cache and reports confusion matrix, precision/recall, per-tier p50/p95, throughput and
// the MVP success line. Output: stdout plus bench/out/<UTC date>.json and .md.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// triageOut is the subset of pkg/triage.Result the bench reads.
type triageOut struct {
	Verdict       string           `json:"verdict"`
	Confidence    float64          `json:"confidence"`
	LatenciesUS   map[string]int64 `json:"latencies_us"`
	TotalUS       int64            `json:"total_us"`
	CloneMS       uint32           `json:"clone_ms"`
	CheckoutMS    uint32           `json:"checkout_ms"`
	EngineVersion string           `json:"engine_version"`
}

// RunResult is one CLI invocation.
type RunResult struct {
	ID          string           `json:"id"`
	Label       string           `json:"label"`
	Commit      string           `json:"commit"`
	Verdict     string           `json:"verdict"`
	Confidence  float64          `json:"confidence"`
	LatenciesUS map[string]int64 `json:"latencies_us,omitempty"`
	TotalUS     int64            `json:"total_us"`
	CloneMS     uint32           `json:"clone_ms"`
	CheckoutMS  uint32           `json:"checkout_ms"`
	WallMS      float64          `json:"wall_ms"` // process wall time incl. startup
	Engine      string           `json:"engine_version,omitempty"`
	Error       string           `json:"error,omitempty"`
}

type config struct {
	dataDir, outDir, bin, cache, engineBin string
	parallel                               int
	timeout                                time.Duration
	fakeEngine, dedup, warm                bool
	filter                                 string
	split                                  string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := findRoot()
	var cfg config
	validate := fs.Bool("validate", false, "only validate the dataset and print counts by label")
	fs.StringVar(&cfg.dataDir, "data", filepath.Join(root, "bench", "data"), "dataset directory")
	fs.StringVar(&cfg.outDir, "out", filepath.Join(root, "bench", "out"), "output directory for <date>.json/.md")
	fs.StringVar(&cfg.bin, "bin", "", "reprogate CLI (default: reprogate on PATH, else ~/.cache/claude-build/reprogate/bin/reprogate)")
	fs.StringVar(&cfg.cache, "cache", defaultCache(), "passed to `reprogate triage --cache` (mirrors, worktrees, index)")
	fs.StringVar(&cfg.engineBin, "engine-bin", "", "passed to `reprogate triage --engine-bin` if set")
	fs.IntVar(&cfg.parallel, "parallel", 2, "concurrent triage processes in the timed phase")
	fs.DurationVar(&cfg.timeout, "timeout", 3*time.Minute, "per-item timeout (passed to the CLI as well)")
	fs.BoolVar(&cfg.fakeEngine, "fake-engine", false, "pass --fake-engine to the CLI (dry run; verdicts are meaningless)")
	fs.BoolVar(&cfg.dedup, "dedup", false, "let the CLI use its simhash dedup store (off: repeated runs would flag items as duplicates)")
	fs.BoolVar(&cfg.warm, "warm", true, "warm the repo cache serially before the timed phase (parallel cold clones of one repo race)")
	fs.StringVar(&cfg.filter, "filter", "", "only run items whose id contains this substring")
	fs.StringVar(&cfg.split, "split", "", "only run items of this split (train, dev or test)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	items, problems := loadItems(cfg.dataDir)
	if *validate {
		return printValidation(stdout, stderr, items, problems)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, "invalid:", p)
		}
		fmt.Fprintln(stderr, "dataset invalid; run with --validate")
		return 1
	}
	if cfg.filter != "" || cfg.split != "" {
		var keep []Item
		for _, it := range items {
			if strings.Contains(it.ID, cfg.filter) && (cfg.split == "" || it.Split == cfg.split) {
				keep = append(keep, it)
			}
		}
		items = keep
	}
	if len(items) == 0 {
		fmt.Fprintln(stderr, "no items to run")
		return 1
	}
	if cfg.parallel < 1 {
		cfg.parallel = 1
	}
	bin, err := resolveBin(cfg.bin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cfg.bin = bin
	return bench(cfg, items, stdout, stderr)
}

func printValidation(stdout, stderr io.Writer, items []Item, problems []string) int {
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Label]++
	}
	fmt.Fprintf(stdout, "items: %d valid\n", len(items))
	for _, k := range verdictKinds {
		if counts[k] > 0 {
			fmt.Fprintf(stdout, "  %-13s %d\n", k, counts[k])
		}
	}
	for _, p := range problems {
		fmt.Fprintln(stderr, "invalid:", p)
	}
	if len(problems) > 0 {
		fmt.Fprintf(stderr, "%d problem(s)\n", len(problems))
		return 1
	}
	fmt.Fprintln(stdout, "OK")
	return 0
}

// findRoot walks up from the working directory to the directory holding go.mod.
func findRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}

func defaultCache() string {
	if v := os.Getenv("RG_CACHE"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cache", "claude-build", "reprogate")
}

func resolveBin(flagBin string) (string, error) {
	if flagBin != "" {
		if p, err := exec.LookPath(expandHome(flagBin)); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("--bin %s: not found or not executable", flagBin)
	}
	if p, err := exec.LookPath("reprogate"); err == nil {
		return p, nil
	}
	home, _ := os.UserHomeDir()
	p := filepath.Join(home, ".cache", "claude-build", "reprogate", "bin", "reprogate")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p, nil
	}
	return "", errors.New("reprogate binary not found: pass --bin")
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[2:])
	}
	return p
}

// triageOnce runs the CLI for one item and parses its JSON stdout.
func triageOnce(ctx context.Context, cfg config, it Item) RunResult {
	r := RunResult{ID: it.ID, Label: it.Label, Commit: it.Commit, Verdict: verdictError}
	args := []string{"triage", it.reportPath, "--repo", it.Repo, "--commit", it.Commit,
		"--cache", cfg.cache, "--timeout", cfg.timeout.String(), "--pretty=false",
		fmt.Sprintf("--dedup=%t", cfg.dedup)}
	if it.Title != "" {
		args = append(args, "--title", it.Title)
	}
	if cfg.fakeEngine {
		args = append(args, "--fake-engine")
	}
	if cfg.engineBin != "" {
		args = append(args, "--engine-bin", cfg.engineBin)
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout+15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cfg.bin, args...)
	var out bytes.Buffer
	errBuf := &tailBuffer{max: 2048}
	cmd.Stdout, cmd.Stderr = &out, errBuf
	start := time.Now()
	err := cmd.Run()
	r.WallMS = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		r.Error = strings.TrimSpace(fmt.Sprintf("%v: %s", err, errBuf.String()))
		return r
	}
	var res triageOut
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		r.Error = fmt.Sprintf("parse stdout JSON: %v", err)
		return r
	}
	if !isKind(res.Verdict) {
		r.Error = fmt.Sprintf("unknown verdict %q", res.Verdict)
		return r
	}
	r.Verdict, r.Confidence, r.LatenciesUS, r.TotalUS = res.Verdict, res.Confidence, res.LatenciesUS, res.TotalUS
	r.CloneMS, r.CheckoutMS, r.Engine = res.CloneMS, res.CheckoutMS, res.EngineVersion
	return r
}

// tailBuffer keeps the last max bytes written (stderr of the CLI).
type tailBuffer struct {
	mu  sync.Mutex
	b   []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}

func bench(cfg config, items []Item, stdout, stderr io.Writer) int {
	ctx := context.Background()
	started := time.Now().UTC()
	fmt.Fprintf(stdout, "bench: %d items, bin=%s, parallel=%d, fake-engine=%t\n", len(items), cfg.bin, cfg.parallel, cfg.fakeEngine)

	// Phase 1: cold/warm-up, serial, one run per distinct repo@commit.
	var warm []RunResult
	var warmWall time.Duration
	if cfg.warm {
		seen := map[string]bool{}
		t0 := time.Now()
		for _, it := range items {
			k := it.Repo + "@" + it.Commit
			if seen[k] {
				continue
			}
			seen[k] = true
			r := triageOnce(ctx, cfg, it)
			warm = append(warm, r)
			status := r.Verdict
			if r.Error != "" {
				status = "error: " + firstLine(r.Error)
			}
			fmt.Fprintf(stdout, "  warm %-32s clone=%dms checkout=%dms %s\n", it.ID, r.CloneMS, r.CheckoutMS, status)
		}
		warmWall = time.Since(t0)
	}

	// Phase 2: timed, parallel.
	results := make([]RunResult, len(items))
	jobs := make(chan int)
	var wg sync.WaitGroup
	t0 := time.Now()
	for w := 0; w < cfg.parallel; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = triageOnce(ctx, cfg, items[i])
			}
		}()
	}
	for i := range items {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	wall := time.Since(t0)

	rep := buildReport(cfg, started, items, warm, warmWall, results, wall)
	md := renderMarkdown(rep)
	fmt.Fprint(stdout, md)

	if err := os.MkdirAll(cfg.outDir, 0o755); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	base := filepath.Join(cfg.outDir, started.Format("2006-01-02"))
	js, _ := json.MarshalIndent(rep, "", "  ")
	if err := os.WriteFile(base+".json", append(js, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(base+".md", []byte(md), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "\nwrote %s.json and %s.md\n", base, base)
	if rep.Errors > 0 {
		fmt.Fprintf(stderr, "%d of %d timed runs failed (see errors in %s.json)\n", rep.Errors, len(results), base)
		return 1
	}
	return 0
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Stat is p50/p95 over n samples, in milliseconds.
type Stat struct {
	N   int      `json:"n"`
	P50 *float64 `json:"p50_ms"`
	P95 *float64 `json:"p95_ms"`
	Max *float64 `json:"max_ms,omitempty"`
}

func stat(vals []float64, withMax bool) Stat {
	s := Stat{N: len(vals)}
	if len(vals) == 0 {
		return s
	}
	p50, p95 := percentile(vals, 50), percentile(vals, 95)
	s.P50, s.P95 = &p50, &p95
	if withMax {
		m := percentile(vals, 100)
		s.Max = &m
	}
	return s
}

// Report is what bench/out/<date>.json holds.
type Report struct {
	StartedAt  string          `json:"started_at"`
	Bin        string          `json:"bin"`
	FakeEngine bool            `json:"fake_engine"`
	Parallel   int             `json:"parallel"`
	Items      int             `json:"items"`
	Errors     int             `json:"errors"`
	Labels     []string        `json:"labels"`
	Verdicts   []string        `json:"verdicts"`
	Confusion  Confusion       `json:"confusion"` // [label][verdict]
	PR         []PR            `json:"precision_recall"`
	Latency    map[string]Stat `json:"latency"`         // per tier + "total", from the CLI's latencies_us/total_us
	TierOrder  []string        `json:"tier_order"`      // rows of Latency in display order
	WallPerRun Stat            `json:"process_wall"`    // whole CLI process incl. startup and repo prep
	RepoPrep   map[string]Stat `json:"repo_prep_timed"` // clone_ms / checkout_ms in the timed phase
	Cold       ColdStats       `json:"cold"`
	Throughput Throughput      `json:"throughput"`
	MVP        MVP             `json:"mvp"`
	Runs       []RunResult     `json:"runs"`
	WarmRuns   []RunResult     `json:"warm_runs,omitempty"`
}

// ColdStats is the warm-up phase: first touch of each repo@commit. Never mixed into tier latency.
type ColdStats struct {
	Runs       int     `json:"runs"`
	WallS      float64 `json:"wall_s"`
	FirstClone float64 `json:"first_clone_ms"` // clone_ms of the very first run (cold mirror if the cache was empty)
	CloneMS    Stat    `json:"clone_ms"`
	CheckoutMS Stat    `json:"checkout_ms"`
}

type Throughput struct {
	Reports       int     `json:"reports"` // successful runs in the timed phase
	WallS         float64 `json:"wall_s"`
	ReportsPerSec float64 `json:"reports_per_s"`
}

func buildReport(cfg config, started time.Time, items []Item, warm []RunResult, warmWall time.Duration, results []RunResult, wall time.Duration) Report {
	rep := Report{StartedAt: started.Format(time.RFC3339), Bin: cfg.bin, FakeEngine: cfg.fakeEngine,
		Parallel: cfg.parallel, Items: len(items), Runs: results, WarmRuns: warm}
	outs := make([]Outcome, len(results))
	tiers := map[string][]float64{}
	var totals, walls, clones, checkouts []float64
	for i, r := range results {
		outs[i] = Outcome{Label: r.Label, Verdict: r.Verdict}
		walls = append(walls, r.WallMS)
		if r.Error != "" {
			rep.Errors++
			continue
		}
		for t, us := range r.LatenciesUS {
			tiers[t] = append(tiers[t], float64(us)/1000)
		}
		totals = append(totals, float64(r.TotalUS)/1000)
		clones = append(clones, float64(r.CloneMS))
		checkouts = append(checkouts, float64(r.CheckoutMS))
	}
	rep.Confusion = confusion(outs)
	rep.Labels, rep.Verdicts = axes(outs)
	rep.PR = precisionRecall(outs, verdictKinds)
	rep.MVP = mvp(outs)
	rep.Latency = map[string]Stat{}
	for t, v := range tiers {
		rep.Latency[t] = stat(v, false)
		rep.TierOrder = append(rep.TierOrder, t)
	}
	sort.Strings(rep.TierOrder)
	rep.Latency["total"] = stat(totals, false)
	rep.TierOrder = append(rep.TierOrder, "total")
	rep.WallPerRun = stat(walls, true)
	rep.RepoPrep = map[string]Stat{"clone_ms": stat(clones, true), "checkout_ms": stat(checkouts, true)}

	var wc, wk []float64
	for _, r := range warm {
		if r.Error == "" {
			wc = append(wc, float64(r.CloneMS))
			wk = append(wk, float64(r.CheckoutMS))
		}
	}
	rep.Cold = ColdStats{Runs: len(warm), WallS: warmWall.Seconds(), CloneMS: stat(wc, true), CheckoutMS: stat(wk, true)}
	if len(warm) > 0 && warm[0].Error == "" {
		rep.Cold.FirstClone = float64(warm[0].CloneMS)
	}
	ok := len(results) - rep.Errors
	rep.Throughput = Throughput{Reports: ok, WallS: wall.Seconds()}
	if wall > 0 {
		rep.Throughput.ReportsPerSec = float64(ok) / wall.Seconds()
	}
	return rep
}

// axes returns label rows (verdict kinds that occur as labels) and verdict columns (all kinds + error if any).
func axes(outs []Outcome) (labels, verdicts []string) {
	hasLabel := map[string]bool{}
	hasErr := false
	for _, o := range outs {
		hasLabel[o.Label] = true
		if o.Verdict == verdictError {
			hasErr = true
		}
	}
	for _, k := range verdictKinds {
		if hasLabel[k] {
			labels = append(labels, k)
		}
	}
	verdicts = append(verdicts, verdictKinds...)
	if hasErr {
		verdicts = append(verdicts, verdictError)
	}
	return labels, verdicts
}

func fmtMS(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.3f", *p)
}

func fmtRatio(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.2f", *p)
}

func fmtPct(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%", *p)
}

func renderMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n# ReproGate bench %s\n\n", r.StartedAt)
	fmt.Fprintf(&b, "bin `%s`, fake engine: %t, parallel %d, items %d, failed runs %d\n", r.Bin, r.FakeEngine, r.Parallel, r.Items, r.Errors)
	if r.FakeEngine {
		b.WriteString("\n**Dry run with the fake engine: verdicts and tier latencies are meaningless.**\n")
	}

	b.WriteString("\n## MVP\n\n")
	fmt.Fprintf(&b, "slop caught: %s (target >= 80), valid wrongly flagged: %s (target <= 5)\n",
		fmtPct(r.MVP.SlopCaughtPct), fmtPct(r.MVP.ValidFlaggedPc))
	fmt.Fprintf(&b, "(%d/%d slop caught, %d/%d valid wrongly flagged, pass: %t)\n",
		r.MVP.SlopCaught, r.MVP.SlopTotal, r.MVP.ValidFlagged, r.MVP.ValidTotal, r.MVP.Pass)

	b.WriteString("\n## Confusion matrix (rows: label, columns: verdict)\n\n| label |")
	for _, v := range r.Verdicts {
		fmt.Fprintf(&b, " %s |", v)
	}
	b.WriteString("\n|---|")
	for range r.Verdicts {
		b.WriteString("---:|")
	}
	b.WriteString("\n")
	for _, l := range r.Labels {
		fmt.Fprintf(&b, "| %s |", l)
		for _, v := range r.Verdicts {
			fmt.Fprintf(&b, " %d |", r.Confusion[l][v])
		}
		b.WriteString("\n")
	}

	b.WriteString("\n## Precision / recall per verdict\n\n| verdict | TP | predicted | labeled | precision | recall |\n|---|---:|---:|---:|---:|---:|\n")
	for _, p := range r.PR {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %s | %s |\n", p.Kind, p.TP, p.Predicted, p.Actual, fmtRatio(p.Precision), fmtRatio(p.Recall))
	}

	b.WriteString("\n## Latency (timed phase, warm repo cache; from the CLI's latencies_us / total_us)\n\n| tier | n | p50 ms | p95 ms |\n|---|---:|---:|---:|\n")
	for _, t := range r.TierOrder {
		s := r.Latency[t]
		fmt.Fprintf(&b, "| %s | %d | %s | %s |\n", t, s.N, fmtMS(s.P50), fmtMS(s.P95))
	}
	fmt.Fprintf(&b, "\nprocess wall per run (incl. startup, repo prep): p50 %s ms, p95 %s ms, max %s ms\n",
		fmtMS(r.WallPerRun.P50), fmtMS(r.WallPerRun.P95), fmtMS(r.WallPerRun.Max))
	fmt.Fprintf(&b, "repo prep in timed phase (not in tier latency): clone p50 %s / p95 %s ms, checkout p50 %s / p95 %s ms\n",
		fmtMS(r.RepoPrep["clone_ms"].P50), fmtMS(r.RepoPrep["clone_ms"].P95),
		fmtMS(r.RepoPrep["checkout_ms"].P50), fmtMS(r.RepoPrep["checkout_ms"].P95))

	b.WriteString("\n## Throughput\n\n")
	fmt.Fprintf(&b, "%d reports in %.3f s wall = %.2f reports/s (parallel %d)\n",
		r.Throughput.Reports, r.Throughput.WallS, r.Throughput.ReportsPerSec, r.Parallel)

	b.WriteString("\n## Cold repo cache (warm-up phase, reported separately)\n\n")
	if r.Cold.Runs == 0 {
		b.WriteString("warm-up disabled (--warm=false)\n")
	} else {
		fmt.Fprintf(&b, "%d serial runs (one per repo@commit) in %.3f s; first run clone %.0f ms\n", r.Cold.Runs, r.Cold.WallS, r.Cold.FirstClone)
		fmt.Fprintf(&b, "clone ms p50 %s / p95 %s / max %s; checkout ms p50 %s / p95 %s / max %s\n",
			fmtMS(r.Cold.CloneMS.P50), fmtMS(r.Cold.CloneMS.P95), fmtMS(r.Cold.CloneMS.Max),
			fmtMS(r.Cold.CheckoutMS.P50), fmtMS(r.Cold.CheckoutMS.P95), fmtMS(r.Cold.CheckoutMS.Max))
	}

	b.WriteString("\n## Runs\n\n| id | label | verdict | conf | total ms | error |\n|---|---|---|---:|---:|---|\n")
	for _, x := range r.Runs {
		e := ""
		if x.Error != "" {
			e = strings.ReplaceAll(firstLine(x.Error), "|", "\\|")
			if len(e) > 120 {
				e = e[:120] + "..."
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %.2f | %.3f | %s |\n", x.ID, x.Label, x.Verdict, x.Confidence, float64(x.TotalUS)/1000, e)
	}
	return b.String()
}
