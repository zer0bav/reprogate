package engineclient

import (
	"context"
	"hash/fnv"
	"strings"
)

// Fake is an in-memory Engine for tests and `--fake-engine` demos. Known
// files/symbols define the "repo"; everything else is NOT_FOUND.
type Fake struct {
	Files   map[string]uint32 // path -> line count
	Symbols map[string]string // symbol -> path
	Refs    []Reference       // what Extract returns
	Rules   []RuleHit
	Slop    float64
	Err     error // returned by every call when set
}

func (f *Fake) Extract(context.Context, string, string) (Extraction, error) {
	if f.Err != nil {
		return Extraction{}, f.Err
	}
	out := make([]Reference, len(f.Refs))
	copy(out, f.Refs)
	return Extraction{References: out}, nil
}

func (f *Fake) Simhash(_ context.Context, text string) (uint64, error) {
	if f.Err != nil {
		return 0, f.Err
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(strings.Join(strings.Fields(text), " "))))
	return h.Sum64(), nil
}

func (f *Fake) SlopRules(context.Context, string, string) ([]RuleHit, error) {
	return f.Rules, f.Err
}

func (f *Fake) EnsureIndex(_ context.Context, repoKey, commit, _ string) (IndexInfo, error) {
	if f.Err != nil {
		return IndexInfo{}, f.Err
	}
	return IndexInfo{IndexID: repoKey + "@" + commit, CacheHit: true, Files: uint32(len(f.Files)), Symbols: uint32(len(f.Symbols))}, nil
}

func (f *Fake) BatchVerify(_ context.Context, _ string, refs []Reference) ([]Reference, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	out := make([]Reference, len(refs))
	for i, r := range refs {
		res := &Resolution{Status: StatusUncheckable}
		switch r.Kind {
		case RefFile:
			res.Status = StatusNotFound
			if _, ok := f.Files[r.Normalized]; ok {
				res.Status, res.MatchedPath = StatusFound, r.Normalized
			}
		case RefSymbol, RefSignature:
			res.Status = StatusNotFound
			if p, ok := f.Symbols[r.Normalized]; ok {
				res.Status, res.MatchedPath = StatusFound, p
			}
		case RefLine:
			n, ok := f.Files[r.File]
			switch {
			case !ok:
				res.Status = StatusNotFound
			case r.Line == 0 || r.Line > n:
				res.Status, res.Note = StatusMismatch, "line beyond end of file"
			default:
				res.Status, res.MatchedPath, res.MatchedLine = StatusFound, r.File, r.Line
			}
		}
		r.Resolution = res
		out[i] = r
	}
	return out, nil
}

func (f *Fake) Score(context.Context, string, string, []Reference) (Score, error) {
	return Score{SlopProbability: f.Slop, Model: "fake"}, f.Err
}

func (f *Fake) Close() error { return nil }
