package main

import (
	"math"
	"sort"
)

// verdictError is the confusion-matrix column for runs that produced no verdict.
const verdictError = "error"

// Outcome is one item's label and the verdict the CLI produced (or verdictError).
type Outcome struct {
	Label   string
	Verdict string
}

// percentile returns the nearest-rank percentile (p in (0,100]) of vals; NaN when empty.
// Nearest rank: the smallest value with at least p% of the samples at or below it.
func percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 || p <= 0 || p > 100 {
		return math.NaN()
	}
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	rank := int(math.Ceil(p / 100 * float64(len(s))))
	if rank < 1 {
		rank = 1
	}
	return s[rank-1]
}

// Confusion counts outcomes as counts[label][verdict].
type Confusion map[string]map[string]int

func confusion(outs []Outcome) Confusion {
	c := Confusion{}
	for _, o := range outs {
		if c[o.Label] == nil {
			c[o.Label] = map[string]int{}
		}
		c[o.Label][o.Verdict]++
	}
	return c
}

// PR is precision/recall for one verdict kind; nil means undefined (0/0).
type PR struct {
	Kind      string   `json:"kind"`
	TP        int      `json:"tp"`
	Predicted int      `json:"predicted"` // items that got this verdict
	Actual    int      `json:"actual"`    // items labeled this kind
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
}

func ratio(num, den int) *float64 {
	if den == 0 {
		return nil
	}
	v := float64(num) / float64(den)
	return &v
}

// precisionRecall computes per-kind precision (TP / predicted) and recall (TP / actual).
// Error outcomes count against recall but never as a prediction of any kind.
func precisionRecall(outs []Outcome, kinds []string) []PR {
	res := make([]PR, 0, len(kinds))
	for _, k := range kinds {
		var pr PR
		pr.Kind = k
		for _, o := range outs {
			if o.Verdict == k {
				pr.Predicted++
			}
			if o.Label == k {
				pr.Actual++
				if o.Verdict == k {
					pr.TP++
				}
			}
		}
		pr.Precision = ratio(pr.TP, pr.Predicted)
		pr.Recall = ratio(pr.TP, pr.Actual)
		res = append(res, pr)
	}
	return res
}

// MVP is the M1 success line: share of slop caught and of valid reports wrongly flagged.
type MVP struct {
	SlopTotal      int      `json:"slop_total"`
	SlopCaught     int      `json:"slop_caught"`
	SlopCaughtPct  *float64 `json:"slop_caught_pct"`
	ValidTotal     int      `json:"valid_total"`
	ValidFlagged   int      `json:"valid_wrongly_flagged"`
	ValidFlaggedPc *float64 `json:"valid_wrongly_flagged_pct"`
	Pass           bool     `json:"pass"`
}

func isSlopLabel(l string) bool    { return l == "hallucinated" || l == "unfounded" }
func isValidLabel(l string) bool   { return l == "reproduced" || l == "plausible" }
func caughtVerdict(v string) bool  { return v == "hallucinated" || v == "unfounded" || v == "duplicate" }
func flaggedVerdict(v string) bool { return v == "hallucinated" || v == "unfounded" }

// mvp: slop = labels hallucinated|unfounded, caught = verdict hallucinated|unfounded|duplicate;
// valid = labels reproduced|plausible, wrongly flagged = verdict hallucinated|unfounded.
// Errors count as not caught and not flagged. Targets: caught >= 80 %, flagged <= 5 %.
func mvp(outs []Outcome) MVP {
	var m MVP
	for _, o := range outs {
		switch {
		case isSlopLabel(o.Label):
			m.SlopTotal++
			if caughtVerdict(o.Verdict) {
				m.SlopCaught++
			}
		case isValidLabel(o.Label):
			m.ValidTotal++
			if flaggedVerdict(o.Verdict) {
				m.ValidFlagged++
			}
		}
	}
	pct := func(n, d int) *float64 {
		r := ratio(n, d)
		if r != nil {
			*r *= 100
		}
		return r
	}
	m.SlopCaughtPct = pct(m.SlopCaught, m.SlopTotal)
	m.ValidFlaggedPc = pct(m.ValidFlagged, m.ValidTotal)
	m.Pass = m.SlopCaughtPct != nil && *m.SlopCaughtPct >= 80 &&
		m.ValidFlaggedPc != nil && *m.ValidFlaggedPc <= 5
	return m
}
