// Package agent is ReproGate's goal-driven agent runtime.
//
// An Agent pursues a Goal: it asks its Planner for the next Tool, runs it,
// folds the resulting signals into State, and stops when Goal.Done(state)
// holds or the Budget runs out. Every step lands in the Trace, which is
// attached to the verdict as audit evidence.
//
// M1 ships a deterministic CheapestFirstPlanner (no LLM). LLM planners plug
// in later via services/llm-router. Raw report text never reaches a
// tool-using agent: tools receive structured State only.
//
// Design: docs/agents/product-agents.md. Implementation: Agent G (M1).
package agent

import (
	"context"
	"time"
)

// CostClass orders tools from cheapest to most expensive.
type CostClass int

const (
	CostRules     CostClass = iota // T0, microseconds
	CostGrounding                  // T1, milliseconds, warm cache
	CostModel                      // T2, local small models
	CostLLM                        // T3, remote/local LLM, money
	CostSandbox                    // T4, seconds to minutes
)

// Budget caps an agent run.
type Budget struct {
	MaxSteps   int
	MaxWall    time.Duration
	MaxCostUSD float64
}

// Goal is what an agent works toward.
type Goal struct {
	Agent     string // "triage", "repro", "critic"
	Objective string // human readable
	// Done reports whether the goal is met for the current state.
	Done   func(*State) bool
	Budget Budget
}

// Signal mirrors reprogate.v1.Signal; converted at the service boundary.
type Signal struct {
	ID          string   `json:"id"`
	Tier        int      `json:"tier"`
	Name        string   `json:"name"`
	Value       float64  `json:"value"`  // [-1, 1], negative = slop evidence
	Weight      float64  `json:"weight"` // log-odds weight
	Hard        bool     `json:"hard,omitempty"`
	HardVerdict string   `json:"hard_verdict,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
}

// State is the structured, sanitized working memory shared by tools.
type State struct {
	ReportID   string
	Signals    []Signal
	Confidence float64
	Verdict    string
	Facts      map[string]any // structured outputs (references, simhash, ...)
	CostUSD    float64
}

// Tool is one pipeline capability (dedup, rules, grounding, classifier, llm, sandbox).
type Tool interface {
	Name() string
	Cost() CostClass
	Enabled(*State) bool
	Run(ctx context.Context, s *State) ([]Signal, error)
}

// Planner chooses the next tool, or nil when nothing useful is left.
type Planner interface {
	Next(s *State, done map[string]bool, tools []Tool) (Tool, string)
}

// Step is one entry in the audit trace.
type Step struct {
	Index           int
	Tool            string
	Reason          string
	Outcome         string
	Err             string
	Duration        time.Duration
	SignalIDs       []string
	ConfidenceAfter float64
}

// Trace records an agent run.
type Trace struct {
	Goal       string
	Steps      []Step
	StopReason string
	Total      time.Duration
}

// Fuser turns accumulated signals into (verdict, confidence).
type Fuser interface {
	Fuse(signals []Signal) (verdict string, confidence float64)
}

// Agent runs the goal loop; see Run in run.go.
type Agent struct {
	Goal        Goal
	Planner     Planner
	Tools       []Tool
	Fuser       Fuser
	ToolTimeout time.Duration // per tool call; 0 = DefaultToolTimeout
}
