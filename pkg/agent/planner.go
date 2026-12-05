package agent

import (
	"fmt"
	"sort"
)

// CheapestFirstPlanner is the deterministic, zero-LLM planner: it returns the
// cheapest tool not yet attempted. Ties keep registration order. It is always
// the fallback when no LLM planner is configured.
type CheapestFirstPlanner struct{}

// Next implements Planner.
func (CheapestFirstPlanner) Next(s *State, done map[string]bool, tools []Tool) (Tool, string) {
	idx := make([]int, 0, len(tools))
	for i, t := range tools {
		if !done[t.Name()] {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return nil, ""
	}
	sort.SliceStable(idx, func(a, b int) bool { return tools[idx[a]].Cost() < tools[idx[b]].Cost() })
	t := tools[idx[0]]
	return t, fmt.Sprintf("cheapest remaining (%s); confidence %.2f below goal", t.Cost(), s.Confidence)
}

// String names a cost class.
func (c CostClass) String() string {
	switch c {
	case CostRules:
		return "rules"
	case CostGrounding:
		return "grounding"
	case CostModel:
		return "model"
	case CostLLM:
		return "llm"
	case CostSandbox:
		return "sandbox"
	}
	return fmt.Sprintf("cost(%d)", int(c))
}

// ConfidenceGoal builds the standard triage goal check: stop once fused
// confidence reaches tau with a decided verdict.
func ConfidenceGoal(tau float64) func(*State) bool {
	return func(s *State) bool {
		return s.Verdict != "" && s.Verdict != "needs_human" && s.Confidence >= tau
	}
}
