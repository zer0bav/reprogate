package engineclient

import (
	"context"
	"errors"
)

// Engine is what the Go side needs from the Rust reprogate-engine. It uses
// plain Go types so pipeline code does not depend on generated protobuf code;
// the gRPC adapter (grpc.go, after `make proto`) converts at the boundary.
type Engine interface {
	Extract(ctx context.Context, title, body string) (Extraction, error)
	Simhash(ctx context.Context, text string) (uint64, error)
	SlopRules(ctx context.Context, title, body string) ([]RuleHit, error)
	EnsureIndex(ctx context.Context, repoKey, commit, worktree string) (IndexInfo, error)
	BatchVerify(ctx context.Context, indexID string, refs []Reference) ([]Reference, error)
	Score(ctx context.Context, title, body string, refs []Reference) (Score, error)
	Close() error
}

// ErrNotWired is returned until the gRPC adapter exists.
var ErrNotWired = errors.New("engine gRPC client not wired yet: run `make proto` and implement grpc.go")

// Reference kinds (mirror reprogate.v1.ReferenceKind without prefix).
const (
	RefFile      = "FILE"
	RefSymbol    = "SYMBOL"
	RefLine      = "LINE"
	RefVersion   = "VERSION"
	RefCVE       = "CVE"
	RefCWE       = "CWE"
	RefSignature = "SIGNATURE"
)

// Resolution statuses (mirror reprogate.v1.ResolutionStatus without prefix).
const (
	StatusFound       = "FOUND"
	StatusNotFound    = "NOT_FOUND"
	StatusMismatch    = "MISMATCH"
	StatusFuzzy       = "FUZZY"
	StatusUncheckable = "UNCHECKABLE"
	StatusRejected    = "REJECTED"
)

// Reference is one claim from the report, optionally resolved against source.
type Reference struct {
	Kind       string      `json:"kind"`
	Raw        string      `json:"raw"`
	Normalized string      `json:"normalized,omitempty"`
	File       string      `json:"file,omitempty"`
	Line       uint32      `json:"line,omitempty"`
	SpanStart  uint32      `json:"span_start"`
	SpanEnd    uint32      `json:"span_end"`
	Resolution *Resolution `json:"resolution,omitempty"`
}

// Checkable reports whether the indexer can verify this kind of reference.
func (r Reference) Checkable() bool {
	switch r.Kind {
	case RefFile, RefSymbol, RefLine, RefSignature:
		return true
	}
	return false
}

// Resolution is the indexer's answer for one reference.
type Resolution struct {
	Status      string   `json:"status"`
	MatchedPath string   `json:"matched_path,omitempty"`
	MatchedLine uint32   `json:"matched_line,omitempty"`
	Snippet     string   `json:"snippet,omitempty"`
	Note        string   `json:"note,omitempty"`
	Candidates  []string `json:"candidates,omitempty"`
}

// CodeBlock is a fenced block from the report (PoC candidate).
type CodeBlock struct {
	Lang      string `json:"lang"`
	Content   string `json:"-"` // untrusted, never echoed in verdict JSON
	SpanStart uint32 `json:"span_start"`
	SpanEnd   uint32 `json:"span_end"`
}

// Extraction is the extractor's output.
type Extraction struct {
	References []Reference `json:"references"`
	CodeBlocks []CodeBlock `json:"code_blocks"`
	Truncated  bool        `json:"truncated"`
}

// RuleHit is one T0 slop-rule match.
type RuleHit struct {
	Rule        string  `json:"rule"`
	Description string  `json:"description"`
	Weight      float64 `json:"weight"` // log-odds; negative = slop evidence
	SpanStart   uint32  `json:"span_start"`
	SpanEnd     uint32  `json:"span_end"`
}

// IndexInfo describes a ready index.
type IndexInfo struct {
	IndexID    string `json:"index_id"`
	CacheHit   bool   `json:"cache_hit"`
	Files      uint32 `json:"files"`
	Symbols    uint32 `json:"symbols"`
	DurationMS uint32 `json:"duration_ms"`
}

// Score is the T2 classifier output.
type Score struct {
	SlopProbability float64 `json:"slop_probability"`
	Model           string  `json:"model"`
}
