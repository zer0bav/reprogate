package triage

import (
	"context"
	"path/filepath"
	"testing"

	ec "github.com/reprogate/reprogate/internal/engineclient"
)

func curlLikeFake() *ec.Fake {
	return &ec.Fake{
		Files:   map[string]uint32{"lib/url.c": 4000, "lib/http.c": 5000},
		Symbols: map[string]string{"Curl_follow": "lib/transfer.c", "Curl_http_input_auth": "lib/http.c"},
	}
}

var co = &Checkout{RepoKey: "k", Commit: "abc", WorktreePath: "/nonexistent"}

func TestHallucinatedReport(t *testing.T) {
	f := curlLikeFake()
	f.Refs = []ec.Reference{
		{Kind: ec.RefFile, Raw: "lib/vquic/quantum.c", Normalized: "lib/vquic/quantum.c"},
		{Kind: ec.RefSymbol, Raw: "Curl_quantum_decrypt()", Normalized: "Curl_quantum_decrypt"},
		{Kind: ec.RefLine, Raw: "lib/url.c:99999", File: "lib/url.c", Line: 99999},
	}
	f.Rules = []ec.RuleHit{{Rule: "generic_impact", Description: "boilerplate impact section", Weight: -0.6}}
	f.Slop = 0.9
	res := (&Pipeline{Engine: f}).Run(context.Background(), Report{ID: "r1", Body: "x"}, co)
	if res.Verdict != "hallucinated" {
		t.Fatalf("verdict = %s (%.2f) summary=%s", res.Verdict, res.Confidence, res.Summary)
	}
	if !res.RequiresHuman {
		t.Fatal("must always require human confirmation")
	}
	// Goal reached after grounding: the classifier should not have run.
	for _, s := range res.Trace.Steps {
		if s.Tool == "t2_classifier" && s.Outcome != "" {
			t.Fatalf("classifier ran although goal was met earlier: %+v", res.Trace)
		}
	}
	if res.Trace.StopReason != "GOAL_MET" {
		t.Fatalf("stop = %s", res.Trace.StopReason)
	}
	if _, ok := res.LatenciesUS["t1"]; !ok {
		t.Fatalf("missing t1 latency: %v", res.LatenciesUS)
	}
}

func TestGroundedReportIsNotSlop(t *testing.T) {
	f := curlLikeFake()
	f.Refs = []ec.Reference{
		{Kind: ec.RefFile, Raw: "lib/http.c", Normalized: "lib/http.c"},
		{Kind: ec.RefSymbol, Raw: "Curl_http_input_auth()", Normalized: "Curl_http_input_auth"},
		{Kind: ec.RefLine, Raw: "lib/http.c:1234", File: "lib/http.c", Line: 1234},
	}
	f.Rules = []ec.RuleHit{{Rule: "has_sanitizer_trace", Description: "ASan stack trace present", Weight: 1.2}}
	f.Slop = 0.1
	res := (&Pipeline{Engine: f}).Run(context.Background(), Report{ID: "r2"}, co)
	if res.Verdict == "hallucinated" || res.Verdict == "unfounded" {
		t.Fatalf("grounded report flagged as slop: %s %.2f", res.Verdict, res.Confidence)
	}
}

func TestNoRepoSkipsGrounding(t *testing.T) {
	res := (&Pipeline{Engine: curlLikeFake()}).Run(context.Background(), Report{ID: "r3"}, nil)
	for _, s := range res.Trace.Steps {
		if s.Tool == "t1_grounding" && s.Outcome != "SKIPPED" {
			t.Fatalf("grounding ran without a checkout: %+v", s)
		}
	}
}

func TestDuplicateIsHard(t *testing.T) {
	store := &FileStore{Path: filepath.Join(t.TempDir(), "dedup.json")}
	f := curlLikeFake()
	p := &Pipeline{Engine: f, Store: store, AddToStore: true}
	p.Run(context.Background(), Report{ID: "first", Body: "Same body text"}, nil)
	res := p.Run(context.Background(), Report{ID: "second", Body: "same   BODY text"}, nil)
	if res.Verdict != "duplicate" || res.Trace.StopReason != "HARD_SIGNAL" {
		t.Fatalf("got %s / %s", res.Verdict, res.Trace.StopReason)
	}
	if len(res.NearDuplicates) != 1 || res.NearDuplicates[0] != "first" {
		t.Fatalf("near dups = %v", res.NearDuplicates)
	}
}

func TestClipNeutralizesControlChars(t *testing.T) {
	if got := clip("a\x1b[31mb\nc", 100); got != "a [31mb c" {
		t.Fatalf("clip = %q", got)
	}
}
