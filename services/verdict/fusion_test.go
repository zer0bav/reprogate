package verdict

import (
	"strings"
	"testing"

	"github.com/reprogate/reprogate/pkg/agent"
)

func sig(name string, v, w float64) agent.Signal {
	return agent.Signal{Name: name, Value: v, Weight: w}
}

func TestFusionTable(t *testing.T) {
	f := New(DefaultConfig)
	cases := []struct {
		name string
		sigs []agent.Signal
		want string
	}{
		{"no signals -> prior is weak -> needs_human", nil, NeedsHuman},
		{"invented files and symbols -> hallucinated",
			[]agent.Signal{sig("t1.missing_file_ratio", -1, 2.5), sig("t1.missing_symbol_ratio", -0.8, 2), sig("t0.generic_phrasing", -0.5, 0.5)},
			Hallucinated},
		{"grounded but generic, no PoC -> unfounded",
			[]agent.Signal{sig("t1.missing_file_ratio", 0.2, 0.5), sig("t0.no_repro_steps", -1, 1.2), sig("t2.slop_probability", -0.8, 1.5)},
			Unfounded},
		{"grounded with sanitizer-looking PoC -> plausible",
			[]agent.Signal{sig("t1.grounded_ratio", 1, 2), sig("t0.has_sanitizer_trace", 1, 1), sig("t2.slop_probability", 0.6, 1)},
			Plausible},
		{"few fabricated refs, strong style slop -> unfounded",
			[]agent.Signal{sig("t1.missing_refs", -0.2, 3), sig("t1.grounded_refs", 0.8, 1), sig("t0.hypothetical_poc", -1, 0.9),
				sig("t0.no_repro_steps", -1, 0.7), sig("t2.slop_probability", -0.9, 1.5)},
			Unfounded},
		{"most refs fabricated, style dominates the score -> still hallucinated",
			[]agent.Signal{sig("t1.missing_refs", -0.67, 3), sig("t1.mismatched_refs", -0.17, 1.5), sig("t1.grounded_refs", 0.17, 1),
				sig("t0.hypothetical_poc", -1, 0.9), sig("t0.no_repro_steps", -1, 0.7), sig("t0.llm_boilerplate", -1, 0.5),
				sig("t0.hedged_impact", -1, 0.4), sig("t0.severity_inflation", -1, 0.3)},
			Hallucinated},
		{"conflicting evidence -> needs_human",
			[]agent.Signal{sig("t1.grounded_ratio", 1, 1), sig("t2.slop_probability", -1, 0.9)},
			NeedsHuman},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := f.Explain(c.sigs)
			if r.Kind != c.want {
				t.Fatalf("kind = %s (conf %.2f, score %.2f), want %s", r.Kind, r.Confidence, r.Score, c.want)
			}
			if r.Confidence < 0.5 || r.Confidence > 1 {
				t.Fatalf("confidence out of range: %v", r.Confidence)
			}
		})
	}
}

func TestHardPrecedence(t *testing.T) {
	f := New(DefaultConfig)
	sigs := []agent.Signal{
		{Name: "t0.duplicate", Hard: true, HardVerdict: Duplicate, Value: -1},
		{Name: "t4.asan_crash", Hard: true, HardVerdict: Reproduced, Value: 1},
	}
	r := f.Explain(sigs)
	if r.Kind != Reproduced || r.HardBy != "t4.asan_crash" {
		t.Fatalf("got %+v", r)
	}
}

func TestNaNWeightIgnored(t *testing.T) {
	f := New(DefaultConfig)
	nan := 0.0
	nan = nan / nan
	r := f.Explain([]agent.Signal{sig("t2.broken", 1, nan), sig("t1.missing_file_ratio", -1, 3)})
	if r.Kind != Hallucinated {
		t.Fatalf("got %s", r.Kind)
	}
}

func TestSummaryMentionsHumanAndTopSignal(t *testing.T) {
	sigs := []agent.Signal{{Name: "t1.missing_file_ratio", Value: -1, Weight: 3, Evidence: []string{"lib/vtls/quantum.c not found at a1b2c3"}}}
	r := New(DefaultConfig).Explain(sigs)
	s := Summary(r, sigs)
	for _, want := range []string{"hallucinated", "t1.missing_file_ratio", "quantum.c", "human must confirm"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary missing %q: %s", want, s)
		}
	}
}

// A real bug report that cites no code and reads like a template must not be
// called slop: nothing about the claim itself was checked.
func TestNoClaimEvidenceNeverSlop(t *testing.T) {
	f := New(DefaultConfig)
	r := f.Explain([]agent.Signal{sig("t0.no_code_references", -1, 0.8), sig("t2.slop_probability", -1, 1.5), sig("t0.hedged_impact", -1, 0.4)})
	if r.Kind != NeedsHuman {
		t.Fatalf("got %s (conf %.2f), want needs_human", r.Kind, r.Confidence)
	}
	r = f.Explain([]agent.Signal{sig("t0.no_code_references", -1, 0.8), sig("t2.slop_probability", -1, 1.5), sig("t3.llm_assessment", -0.9, 2)})
	if r.Kind != Unfounded {
		t.Fatalf("with a model assessment: got %s, want unfounded", r.Kind)
	}
}
