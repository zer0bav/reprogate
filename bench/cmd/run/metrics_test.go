package main

import (
	"math"
	"testing"
)

func TestPercentileNearestRank(t *testing.T) {
	vals := []float64{15, 20, 35, 40, 50}
	cases := []struct{ p, want float64 }{{5, 15}, {30, 20}, {40, 20}, {50, 35}, {95, 50}, {100, 50}}
	for _, c := range cases {
		if got := percentile(vals, c.p); got != c.want {
			t.Errorf("p%v = %v, want %v", c.p, got, c.want)
		}
	}
	// 1..100: p50 = 50, p95 = 95 under nearest rank.
	var hundred []float64
	for i := 100; i >= 1; i-- { // unsorted input must not matter
		hundred = append(hundred, float64(i))
	}
	if got := percentile(hundred, 50); got != 50 {
		t.Errorf("p50(1..100) = %v", got)
	}
	if got := percentile(hundred, 95); got != 95 {
		t.Errorf("p95(1..100) = %v", got)
	}
	if hundred[0] != 100 {
		t.Error("percentile mutated its input")
	}
	if got := percentile([]float64{7}, 95); got != 7 {
		t.Errorf("single sample p95 = %v", got)
	}
	if !math.IsNaN(percentile(nil, 50)) || !math.IsNaN(percentile(vals, 0)) || !math.IsNaN(percentile(vals, 101)) {
		t.Error("empty input / bad p should give NaN")
	}
}

var sample = []Outcome{
	{"hallucinated", "hallucinated"},
	{"hallucinated", "unfounded"},
	{"unfounded", "unfounded"},
	{"unfounded", "plausible"},
	{"unfounded", "duplicate"},
	{"plausible", "plausible"},
	{"plausible", "hallucinated"},
	{"plausible", verdictError},
}

func TestConfusion(t *testing.T) {
	c := confusion(sample)
	want := map[[2]string]int{
		{"hallucinated", "hallucinated"}: 1, {"hallucinated", "unfounded"}: 1,
		{"unfounded", "unfounded"}: 1, {"unfounded", "plausible"}: 1, {"unfounded", "duplicate"}: 1,
		{"plausible", "plausible"}: 1, {"plausible", "hallucinated"}: 1, {"plausible", verdictError}: 1,
	}
	total := 0
	for l, row := range c {
		for v, n := range row {
			total += n
			if want[[2]string{l, v}] != n {
				t.Errorf("confusion[%s][%s] = %d, want %d", l, v, n, want[[2]string{l, v}])
			}
		}
	}
	if total != len(sample) {
		t.Errorf("total = %d, want %d", total, len(sample))
	}
	labels, verdicts := axes(sample)
	if len(labels) != 3 || labels[0] != "plausible" || labels[1] != "unfounded" || labels[2] != "hallucinated" {
		t.Errorf("labels = %v", labels)
	}
	if verdicts[len(verdicts)-1] != verdictError || len(verdicts) != len(verdictKinds)+1 {
		t.Errorf("verdicts = %v", verdicts)
	}
}

func approx(p *float64, want float64) bool { return p != nil && math.Abs(*p-want) < 1e-9 }

func TestPrecisionRecall(t *testing.T) {
	prs := precisionRecall(sample, verdictKinds)
	by := map[string]PR{}
	for _, p := range prs {
		by[p.Kind] = p
	}
	// hallucinated: predicted 2 (1 right), labeled 2 -> P 0.5, R 0.5
	if h := by["hallucinated"]; h.TP != 1 || h.Predicted != 2 || h.Actual != 2 || !approx(h.Precision, 0.5) || !approx(h.Recall, 0.5) {
		t.Errorf("hallucinated = %+v", h)
	}
	// unfounded: predicted 2 (1 right), labeled 3 -> P 0.5, R 1/3
	if u := by["unfounded"]; u.TP != 1 || !approx(u.Precision, 0.5) || !approx(u.Recall, 1.0/3) {
		t.Errorf("unfounded = %+v", u)
	}
	// plausible: predicted 2 (1 right), labeled 3 (the error counts against recall)
	if p := by["plausible"]; !approx(p.Precision, 0.5) || !approx(p.Recall, 1.0/3) {
		t.Errorf("plausible = %+v", p)
	}
	// duplicate: predicted 1, never a label -> P 0, R undefined
	if d := by["duplicate"]; !approx(d.Precision, 0) || d.Recall != nil {
		t.Errorf("duplicate = %+v", d)
	}
	// reproduced: neither -> both undefined
	if r := by["reproduced"]; r.Precision != nil || r.Recall != nil {
		t.Errorf("reproduced = %+v", r)
	}
}

func TestMVP(t *testing.T) {
	m := mvp(sample)
	// slop: 5 items; caught = hallucinated, unfounded, unfounded, duplicate = 4 (plausible is a miss)
	if m.SlopTotal != 5 || m.SlopCaught != 4 || !approx(m.SlopCaughtPct, 80) {
		t.Errorf("slop = %+v", m)
	}
	// valid: 3 items; wrongly flagged = 1 (hallucinated); error is not a flag
	if m.ValidTotal != 3 || m.ValidFlagged != 1 || !approx(m.ValidFlaggedPc, 100.0/3) {
		t.Errorf("valid = %+v", m)
	}
	if m.Pass {
		t.Error("33% wrongly flagged must not pass")
	}
	ok := mvp([]Outcome{{"unfounded", "duplicate"}, {"plausible", "plausible"}})
	if !ok.Pass {
		t.Errorf("expected pass: %+v", ok)
	}
	if e := mvp(nil); e.Pass || e.SlopCaughtPct != nil || e.ValidFlaggedPc != nil {
		t.Errorf("empty = %+v", e)
	}
}
