package adversarial

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	pb "github.com/reprogate/reprogate/gen/go/reprogate/v1"
	ec "github.com/reprogate/reprogate/internal/engineclient"
	"github.com/reprogate/reprogate/pkg/triage"
)

// wireEngine wraps the fake engine and marshals every request exactly as the
// gRPC client does, so wire-level failures (proto3 strings must be UTF-8)
// show up in pipeline tests without a running engine.
type wireEngine struct{ *ec.Fake }

func marshal(m proto.Message) error { _, err := proto.Marshal(m); return err }

func (w wireEngine) Extract(ctx context.Context, title, body string) (ec.Extraction, error) {
	if err := marshal(&pb.ExtractRequest{Title: title, Body: body}); err != nil {
		return ec.Extraction{}, err
	}
	return w.Fake.Extract(ctx, title, body)
}

func (w wireEngine) Simhash(ctx context.Context, text string) (uint64, error) {
	if err := marshal(&pb.SimhashRequest{Text: text}); err != nil {
		return 0, err
	}
	return w.Fake.Simhash(ctx, text)
}

func (w wireEngine) SlopRules(ctx context.Context, title, body string) ([]ec.RuleHit, error) {
	if err := marshal(&pb.SlopRulesRequest{Title: title, Body: body}); err != nil {
		return nil, err
	}
	return w.Fake.SlopRules(ctx, title, body)
}

func (w wireEngine) Score(ctx context.Context, title, body string, refs []ec.Reference) (ec.Score, error) {
	if err := marshal(&pb.ScoreRequest{Title: title, Body: body}); err != nil {
		return ec.Score{}, err
	}
	return w.Fake.Score(ctx, title, body, refs)
}

// F-02: one invalid UTF-8 byte in the title (the CLI derived titles by byte
// slicing; intake will pass webhook titles through) made every engine call
// fail to marshal. No tier produced a signal, so an obvious slop report came
// out as needs_human instead of hallucinated: a reliable T0-T2 bypass.
func TestInvalidUTF8TitleDoesNotDisableTiers(t *testing.T) {
	f := &ec.Fake{
		Files:   map[string]uint32{"lib/url.c": 4000},
		Symbols: map[string]string{"Curl_follow": "lib/transfer.c"},
		Refs: []ec.Reference{
			{Kind: ec.RefFile, Raw: "lib/vquic/quantum.c", Normalized: "lib/vquic/quantum.c"},
			{Kind: ec.RefSymbol, Raw: "Curl_quantum_decrypt()", Normalized: "Curl_quantum_decrypt"},
			{Kind: ec.RefLine, Raw: "lib/url.c:99999", File: "lib/url.c", Line: 99999},
		},
		Rules: []ec.RuleHit{{Rule: "hypothetical_poc", Description: "hypothetical PoC", Weight: -0.9}},
		Slop:  0.9,
	}
	title := strings.Repeat("A", 199) + "\xc3" // what title[:200] makes of "AAA…é"
	co := &triage.Checkout{RepoKey: "ab", Commit: strings.Repeat("a", 40), WorktreePath: "/nonexistent"}
	res := (&triage.Pipeline{Engine: wireEngine{f}}).Run(context.Background(),
		triage.Report{ID: "utf8", Title: title, Body: "Overflow in lib/vquic/quantum.c"}, co)
	for _, s := range res.Trace.Steps {
		if s.Outcome == "ERROR" {
			t.Errorf("step %s failed: %s", s.Tool, s.Error)
		}
	}
	if res.Verdict != "hallucinated" {
		t.Fatalf("verdict = %s, want hallucinated (all tiers must still run)", res.Verdict)
	}
	for _, r := range res.References {
		if !utf8.ValidString(r.Raw) {
			t.Fatalf("invalid UTF-8 in verdict JSON field: %q", r.Raw)
		}
	}
}
