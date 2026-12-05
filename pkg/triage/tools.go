// Package triage builds the M1 TriageAgent: T0-T2 tools over the Rust engine,
// driven by the goal-driven runtime in pkg/agent.
//
// The raw report lives only inside the tools (closure over *Pipeline input);
// agent.State carries structured facts and signals, never report text.
package triage

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strings"

	"github.com/reprogate/reprogate/internal/engineclient"
	"github.com/reprogate/reprogate/pkg/agent"
)

// Tier numbers (mirror reprogate.v1.Tier).
const (
	TierT0 = 1
	TierT1 = 2
	TierT2 = 3
	TierT3 = 4
	TierT4 = 5
)

// Fact keys in agent.State.Facts.
const (
	FactSimhash    = "simhash"
	FactReferences = "references"
	FactCodeBlocks = "code_blocks"
	FactIndex      = "index"
	FactSlopProb   = "slop_probability"
	FactNearDups   = "near_duplicates"
)

// Signal weights (log-odds). Starting values, to be tuned on bench/; every
// change must come with a bench run (docs/agents/goals/E-bench.md).
const (
	wMissingRefs   = 3.0 // invented files/symbols/lines: the strongest slop tell
	wMismatchRefs  = 1.5 // real file, wrong line/signature
	wGroundedRefs  = 1.0 // real references are weak evidence: slop cites real code too
	wNoCodeRefs    = 0.8 // vague reports with nothing checkable
	wSlopModel     = 1.5
	wNearDuplicate = 1.0
)

// Dedup thresholds in simhash Hamming distance (64-bit).
const (
	dupHard = 3  // near-identical text: duplicate
	dupSoft = 10 // similar text: weak evidence
)

// input is what tools see about the report; never stored in State.
type input struct {
	title, body string
}

// --- t0_dedup ---------------------------------------------------------------

type dedupTool struct {
	eng   engineclient.Engine
	in    *input
	store Store
}

func (t *dedupTool) Name() string              { return "t0_dedup" }
func (t *dedupTool) Cost() agent.CostClass     { return agent.CostRules }
func (t *dedupTool) Enabled(*agent.State) bool { return true }

func (t *dedupTool) Run(ctx context.Context, s *agent.State) ([]agent.Signal, error) {
	h, err := t.eng.Simhash(ctx, t.in.title+"\n"+t.in.body)
	if err != nil {
		return nil, err
	}
	s.Facts[FactSimhash] = fmt.Sprintf("%016x", h)
	if t.store == nil {
		return nil, nil
	}
	near, err := t.store.Near(h, dupSoft)
	if err != nil {
		return nil, err
	}
	if len(near) == 0 {
		return nil, nil
	}
	sort.Slice(near, func(i, j int) bool { return near[i].Distance < near[j].Distance })
	ids := make([]string, 0, len(near))
	for _, n := range near {
		if n.ReportID != s.ReportID {
			ids = append(ids, n.ReportID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	s.Facts[FactNearDups] = ids
	best := near[0]
	ev := []string{fmt.Sprintf("simhash distance %d to report %s", best.Distance, best.ReportID)}
	if best.Distance <= dupHard {
		return []agent.Signal{{Tier: TierT0, Name: "t0.duplicate", Value: -1, Weight: 0,
			Hard: true, HardVerdict: "duplicate", Evidence: ev}}, nil
	}
	v := -(1 - float64(best.Distance-dupHard)/float64(dupSoft-dupHard+1))
	return []agent.Signal{{Tier: TierT0, Name: "t0.near_duplicate", Value: v, Weight: wNearDuplicate, Evidence: ev}}, nil
}

// --- t0_rules ---------------------------------------------------------------

type rulesTool struct {
	eng engineclient.Engine
	in  *input
}

func (t *rulesTool) Name() string              { return "t0_rules" }
func (t *rulesTool) Cost() agent.CostClass     { return agent.CostRules }
func (t *rulesTool) Enabled(*agent.State) bool { return true }

func (t *rulesTool) Run(ctx context.Context, _ *agent.State) ([]agent.Signal, error) {
	hits, err := t.eng.SlopRules(ctx, t.in.title, t.in.body)
	if err != nil {
		return nil, err
	}
	// One signal per rule; repeated hits of the same rule do not stack.
	byRule := map[string]engineclient.RuleHit{}
	order := []string{}
	for _, h := range hits {
		if _, ok := byRule[h.Rule]; !ok {
			order = append(order, h.Rule)
		}
		if math.Abs(h.Weight) > math.Abs(byRule[h.Rule].Weight) {
			byRule[h.Rule] = h
		}
	}
	out := make([]agent.Signal, 0, len(order))
	for _, r := range order {
		h := byRule[r]
		v := -1.0
		if h.Weight > 0 {
			v = 1
		}
		out = append(out, agent.Signal{Tier: TierT0, Name: "t0." + r, Value: v, Weight: math.Abs(h.Weight),
			Evidence: []string{h.Description}})
	}
	return out, nil
}

// --- t1_grounding -----------------------------------------------------------

type groundingTool struct {
	eng      engineclient.Engine
	in       *input
	checkout *Checkout // nil = no repo given: tool is disabled
}

func (t *groundingTool) Name() string                { return "t1_grounding" }
func (t *groundingTool) Cost() agent.CostClass       { return agent.CostGrounding }
func (t *groundingTool) Enabled(_ *agent.State) bool { return t.checkout != nil }

func (t *groundingTool) Run(ctx context.Context, s *agent.State) ([]agent.Signal, error) {
	ex, err := t.eng.Extract(ctx, t.in.title, t.in.body)
	if err != nil {
		return nil, fmt.Errorf("extract: %w", err)
	}
	s.Facts[FactCodeBlocks] = len(ex.CodeBlocks)

	idx, err := t.eng.EnsureIndex(ctx, t.checkout.RepoKey, t.checkout.Commit, t.checkout.WorktreePath)
	if err != nil {
		return nil, fmt.Errorf("index: %w", err)
	}
	s.Facts[FactIndex] = idx

	refs := ex.References
	if len(refs) > 0 {
		if refs, err = t.eng.BatchVerify(ctx, idx.IndexID, refs); err != nil {
			return nil, fmt.Errorf("verify: %w", err)
		}
	}
	s.Facts[FactReferences] = refs
	return groundingSignals(refs), nil
}

// groundingSignals turns resolved references into T1 signals. Exported via
// tests; kept pure so fusion behaviour can be golden-tested.
func groundingSignals(refs []engineclient.Reference) []agent.Signal {
	var n, found, missing, mismatch int
	var missingEv, mismatchEv []string
	for _, r := range refs {
		if !r.Checkable() || r.Resolution == nil {
			continue
		}
		n++
		switch r.Resolution.Status {
		case engineclient.StatusFound, engineclient.StatusFuzzy:
			found++
		case engineclient.StatusNotFound, engineclient.StatusRejected:
			missing++
			missingEv = appendEv(missingEv, describeMissing(r))
		case engineclient.StatusMismatch:
			mismatch++
			mismatchEv = appendEv(mismatchEv, fmt.Sprintf("%s %q: %s", strings.ToLower(r.Kind), clip(r.Raw, 80), r.Resolution.Note))
		}
	}
	if n == 0 {
		return []agent.Signal{{Tier: TierT1, Name: "t0.no_code_references", Value: -1, Weight: wNoCodeRefs,
			Evidence: []string{"report names no file, symbol or line that can be checked against the source"}}}
	}
	fn := float64(n)
	var out []agent.Signal
	if missing > 0 {
		out = append(out, agent.Signal{Tier: TierT1, Name: "t1.missing_refs", Value: -float64(missing) / fn, Weight: wMissingRefs,
			Evidence: append([]string{fmt.Sprintf("%d of %d checkable references do not exist at this commit", missing, n)}, missingEv...)})
	}
	if mismatch > 0 {
		out = append(out, agent.Signal{Tier: TierT1, Name: "t1.mismatched_refs", Value: -float64(mismatch) / fn, Weight: wMismatchRefs,
			Evidence: append([]string{fmt.Sprintf("%d of %d references exist but the claim about them is wrong", mismatch, n)}, mismatchEv...)})
	}
	if found > 0 {
		out = append(out, agent.Signal{Tier: TierT1, Name: "t1.grounded_refs", Value: float64(found) / fn, Weight: wGroundedRefs,
			Evidence: []string{fmt.Sprintf("%d of %d checkable references exist at this commit", found, n)}})
	}
	return out
}

func describeMissing(r engineclient.Reference) string {
	s := fmt.Sprintf("%s %q not found", strings.ToLower(r.Kind), clip(r.Raw, 80))
	if r.Resolution.Status == engineclient.StatusRejected {
		s = fmt.Sprintf("%s %q rejected (unsafe path)", strings.ToLower(r.Kind), clip(r.Raw, 80))
	}
	if c := r.Resolution.Candidates; len(c) > 0 {
		if len(c) > 3 {
			c = c[:3]
		}
		s += "; nearest: " + strings.Join(c, ", ")
	}
	return s
}

const maxEvidence = 8

func appendEv(ev []string, s string) []string {
	if len(ev) >= maxEvidence {
		return ev
	}
	return append(ev, s)
}

// clip bounds report-derived strings in evidence (they are untrusted).
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// --- t2_classifier ----------------------------------------------------------

type classifierTool struct {
	eng engineclient.Engine
	in  *input
}

func (t *classifierTool) Name() string              { return "t2_classifier" }
func (t *classifierTool) Cost() agent.CostClass     { return agent.CostModel }
func (t *classifierTool) Enabled(*agent.State) bool { return true }

func (t *classifierTool) Run(ctx context.Context, s *agent.State) ([]agent.Signal, error) {
	refs, _ := s.Facts[FactReferences].([]engineclient.Reference)
	sc, err := t.eng.Score(ctx, t.in.title, t.in.body, refs)
	if err != nil {
		return nil, err
	}
	p := math.Max(0, math.Min(1, sc.SlopProbability))
	s.Facts[FactSlopProb] = p
	return []agent.Signal{{Tier: TierT2, Name: "t2.slop_probability", Value: 1 - 2*p, Weight: wSlopModel,
		Evidence: []string{fmt.Sprintf("model %s: slop probability %.2f", sc.Model, p)}}}, nil
}

// --- disabled future tiers --------------------------------------------------

// disabledTool keeps T3/T4 visible in the trace as SKIPPED until they exist.
type disabledTool struct {
	name string
	cost agent.CostClass
}

func (t disabledTool) Name() string              { return t.name }
func (t disabledTool) Cost() agent.CostClass     { return t.cost }
func (t disabledTool) Enabled(*agent.State) bool { return false }
func (t disabledTool) Run(context.Context, *agent.State) ([]agent.Signal, error) {
	return nil, nil
}

// hamming is used by stores.
func hamming(a, b uint64) int { return bits.OnesCount64(a ^ b) }
