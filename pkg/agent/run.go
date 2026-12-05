package agent

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Stop reasons (mirror reprogate.v1.StopReason names).
const (
	StopGoalMet     = "GOAL_MET"
	StopHardSignal  = "HARD_SIGNAL"
	StopBudgetSteps = "BUDGET_STEPS"
	StopBudgetTime  = "BUDGET_TIME"
	StopBudgetCost  = "BUDGET_COST"
	StopNoToolsLeft = "NO_TOOLS_LEFT"
	StopCancelled   = "CANCELLED"
)

// Step outcomes (mirror reprogate.v1.StepOutcome names).
const (
	OutcomeOK      = "OK"
	OutcomeError   = "ERROR"
	OutcomeSkipped = "SKIPPED"
	OutcomeTimeout = "TIMEOUT"
)

// DefaultToolTimeout bounds a single tool call when Agent.ToolTimeout is zero.
const DefaultToolTimeout = 5 * time.Second

// Coster is optionally implemented by tools that spend money (LLM calls).
// It is read after Run returns.
type Coster interface {
	LastCostUSD() float64
}

// Run pursues a.Goal starting from s. It never returns an error: failures are
// recorded as step outcomes so the verdict can still be produced from whatever
// signals were collected. The returned State is s, mutated.
func (a *Agent) Run(ctx context.Context, s *State) (*State, Trace) {
	start := time.Now()
	tr := Trace{Goal: a.Goal.Agent + ": " + a.Goal.Objective}
	if s.Facts == nil {
		s.Facts = map[string]any{}
	}

	if b := a.Goal.Budget.MaxWall; b > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, b)
		defer cancel()
	}

	toolTimeout := a.ToolTimeout
	if toolTimeout <= 0 {
		toolTimeout = DefaultToolTimeout
	}

	done := make(map[string]bool, len(a.Tools))
	finish := func(reason string) (*State, Trace) {
		tr.StopReason = reason
		tr.Total = time.Since(start)
		return s, tr
	}

	for {
		// Goal check first: an earlier step may already have settled it.
		if a.Goal.Done != nil && a.Goal.Done(s) {
			return finish(StopGoalMet)
		}
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return finish(StopBudgetTime)
			}
			return finish(StopCancelled)
		}
		if m := a.Goal.Budget.MaxSteps; m > 0 && len(tr.Steps) >= m {
			return finish(StopBudgetSteps)
		}
		if m := a.Goal.Budget.MaxCostUSD; m > 0 && s.CostUSD >= m {
			return finish(StopBudgetCost)
		}

		tool, reason := a.Planner.Next(s, done, a.Tools)
		if tool == nil {
			return finish(StopNoToolsLeft)
		}
		done[tool.Name()] = true

		step := Step{Index: len(tr.Steps), Tool: tool.Name(), Reason: reason}
		if !tool.Enabled(s) {
			step.Outcome = OutcomeSkipped
			step.ConfidenceAfter = s.Confidence
			tr.Steps = append(tr.Steps, step)
			continue
		}

		sigs, dur, err := runTool(ctx, tool, s, toolTimeout)
		step.Duration = dur
		switch {
		case err == nil:
			step.Outcome = OutcomeOK
		case errors.Is(err, context.DeadlineExceeded):
			step.Outcome = OutcomeTimeout
			step.Err = err.Error()
		default:
			step.Outcome = OutcomeError
			step.Err = err.Error()
		}
		if c, ok := tool.(Coster); ok {
			s.CostUSD += c.LastCostUSD()
		}

		hard := false
		for i := range sigs {
			if sigs[i].ID == "" {
				sigs[i].ID = fmt.Sprintf("%s#%d.%d", tool.Name(), step.Index, i)
			}
			step.SignalIDs = append(step.SignalIDs, sigs[i].ID)
			hard = hard || sigs[i].Hard
		}
		s.Signals = append(s.Signals, sigs...)
		if a.Fuser != nil {
			s.Verdict, s.Confidence = a.Fuser.Fuse(s.Signals)
		}
		step.ConfidenceAfter = s.Confidence
		tr.Steps = append(tr.Steps, step)

		if hard {
			return finish(StopHardSignal)
		}
	}
}

// runTool executes one tool with its own deadline and recovers panics, so a
// buggy tool cannot take down the triage of an attacker-supplied report.
func runTool(ctx context.Context, t Tool, s *State, timeout time.Duration) (sigs []Signal, dur time.Duration, err error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	defer func() {
		dur = time.Since(start)
		if r := recover(); r != nil {
			sigs, err = nil, fmt.Errorf("tool %s panicked: %v", t.Name(), r)
		}
	}()
	sigs, err = t.Run(tctx, s)
	if err == nil && tctx.Err() != nil {
		err = tctx.Err()
	}
	return sigs, dur, err
}
