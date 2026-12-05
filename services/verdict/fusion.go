package verdict

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/reprogate/reprogate/pkg/agent"
)

// Verdict kind names (mirror reprogate.v1.VerdictKind, lower snake case).
const (
	Reproduced   = "reproduced"
	Plausible    = "plausible"
	Unfounded    = "unfounded"
	Hallucinated = "hallucinated"
	Duplicate    = "duplicate"
	OutOfScope   = "out_of_scope"
	NeedsHuman   = "needs_human"
)

// Signal name prefixes by tier. Tools must name signals "<tier>.<what>".
const (
	PrefixT0 = "t0."
	PrefixT1 = "t1."
	PrefixT2 = "t2."
	PrefixT3 = "t3."
	PrefixT4 = "t4."
)

// Config tunes fusion. Zero values are replaced by DefaultConfig.
type Config struct {
	// Prior is the starting log-odds that a report is real. Negative because
	// most incoming reports are invalid (curl reported < 5% valid).
	Prior float64
	// MinDecide: below this confidence the verdict is needs_human.
	MinDecide float64
	// HallucinationShare: when the slop evidence from T1 grounding is at least
	// this share of all slop evidence, the report is "hallucinated" (invented
	// files/symbols/lines) rather than merely "unfounded".
	HallucinationShare float64
}

// DefaultConfig is the zero-LLM M1 setting. Tuned on bench/, not guessed:
// revisit after every bench run.
var DefaultConfig = Config{Prior: -0.5, MinDecide: 0.6, HallucinationShare: 0.5}

// Fuser implements agent.Fuser with weighted log-odds.
type Fuser struct{ Cfg Config }

// New returns a Fuser with defaults filled in.
func New(c Config) Fuser {
	if c.MinDecide == 0 {
		c.MinDecide = DefaultConfig.MinDecide
	}
	if c.HallucinationShare == 0 {
		c.HallucinationShare = DefaultConfig.HallucinationShare
	}
	return Fuser{Cfg: c}
}

// Fuse implements agent.Fuser.
func (f Fuser) Fuse(sigs []agent.Signal) (string, float64) {
	r := f.Explain(sigs)
	return r.Kind, r.Confidence
}

// Contribution is one signal's share of the decision.
type Contribution struct {
	Name    string
	LogOdds float64
}

// Result is the full fusion outcome, used for the evidence summary.
type Result struct {
	Kind       string
	Confidence float64
	PReal      float64 // probability the report describes a real issue
	Score      float64 // log-odds
	Top        []Contribution
	HardBy     string // signal name when a hard signal decided
}

// Explain fuses and keeps the reasoning.
func (f Fuser) Explain(sigs []agent.Signal) Result {
	// Hard signals win, in this precedence: a reproduction beats everything,
	// then scope, then duplicates. Several hard signals are rare; be explicit.
	if r, ok := hardResult(sigs); ok {
		return r
	}

	score := f.Cfg.Prior
	var slopTotal, slopT1 float64
	contribs := make([]Contribution, 0, len(sigs))
	for _, s := range sigs {
		lo := clamp(s.Value, -1, 1) * s.Weight
		if math.IsNaN(lo) || math.IsInf(lo, 0) {
			continue
		}
		score += lo
		contribs = append(contribs, Contribution{Name: s.Name, LogOdds: lo})
		if lo < 0 {
			slopTotal += -lo
			if strings.HasPrefix(s.Name, PrefixT1) {
				slopT1 += -lo
			}
		}
	}
	sort.SliceStable(contribs, func(i, j int) bool { return math.Abs(contribs[i].LogOdds) > math.Abs(contribs[j].LogOdds) })
	if len(contribs) > 5 {
		contribs = contribs[:5]
	}

	p := sigmoid(score)
	conf := math.Max(p, 1-p)
	res := Result{PReal: p, Score: score, Top: contribs, Confidence: conf}

	switch {
	case len(contribs) == 0:
		// The prior alone must never decide a verdict.
		res.Kind = NeedsHuman
	case conf < f.Cfg.MinDecide:
		res.Kind = NeedsHuman
	case p >= 0.5:
		// Without a sandbox reproduction the best a real-looking report gets is plausible.
		res.Kind = Plausible
	case slopTotal > 0 && slopT1/slopTotal >= f.Cfg.HallucinationShare:
		res.Kind = Hallucinated
	default:
		res.Kind = Unfounded
	}
	return res
}

var hardPrecedence = map[string]int{Reproduced: 0, OutOfScope: 1, Duplicate: 2, Hallucinated: 3, Unfounded: 4, NeedsHuman: 5}

func hardResult(sigs []agent.Signal) (Result, bool) {
	best, bestRank := -1, math.MaxInt
	for i, s := range sigs {
		if !s.Hard {
			continue
		}
		rank, ok := hardPrecedence[s.HardVerdict]
		if !ok {
			rank = len(hardPrecedence)
		}
		if rank < bestRank {
			best, bestRank = i, rank
		}
	}
	if best < 0 {
		return Result{}, false
	}
	s := sigs[best]
	conf := math.Abs(s.Value)
	if conf == 0 || conf > 1 {
		conf = 0.95
	}
	return Result{Kind: s.HardVerdict, Confidence: conf, HardBy: s.Name,
		Top: []Contribution{{Name: s.Name, LogOdds: math.Inf(sign(s.Value))}}}, true
}

// Summary is a short, evidence-based paragraph for humans. It never echoes
// report text: only signal names and numbers, which are engine-generated.
func Summary(r Result, sigs []agent.Signal) string {
	var b strings.Builder
	if r.HardBy != "" {
		fmt.Fprintf(&b, "Verdict %s decided by hard signal %s.", r.Kind, r.HardBy)
	} else {
		fmt.Fprintf(&b, "Verdict %s with confidence %.2f (P(real)=%.2f, log-odds %.2f).", r.Kind, r.Confidence, r.PReal, r.Score)
		if len(r.Top) > 0 {
			b.WriteString(" Main evidence:")
			for i, c := range r.Top {
				if i > 0 {
					b.WriteString(";")
				}
				fmt.Fprintf(&b, " %s (%+.2f)", c.Name, c.LogOdds)
			}
			b.WriteString(".")
		}
	}
	for _, s := range sigs {
		if s.Name == r.HardBy || (len(r.Top) > 0 && s.Name == r.Top[0].Name) {
			if len(s.Evidence) > 0 {
				fmt.Fprintf(&b, " Example: %s", s.Evidence[0])
			}
			break
		}
	}
	b.WriteString(" A human must confirm before any action.")
	return b.String()
}

func sigmoid(x float64) float64 { return 1 / (1 + math.Exp(-x)) }

func clamp(v, lo, hi float64) float64 { return math.Max(lo, math.Min(hi, v)) }

func sign(v float64) int {
	if v < 0 {
		return -1
	}
	return 1
}
