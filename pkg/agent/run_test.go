package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeTool struct {
	name    string
	cost    CostClass
	enabled bool
	sigs    []Signal
	err     error
	sleep   time.Duration
	panics  bool
	calls   *[]string
}

func (f *fakeTool) Name() string        { return f.name }
func (f *fakeTool) Cost() CostClass     { return f.cost }
func (f *fakeTool) Enabled(*State) bool { return f.enabled }
func (f *fakeTool) Run(ctx context.Context, _ *State) ([]Signal, error) {
	if f.calls != nil {
		*f.calls = append(*f.calls, f.name)
	}
	if f.panics {
		panic("boom")
	}
	if f.sleep > 0 {
		select {
		case <-time.After(f.sleep):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.sigs, f.err
}

// sumFuser: confidence = |sum(value*weight)| capped at 1, verdict by sign.
type sumFuser struct{}

func (sumFuser) Fuse(sigs []Signal) (string, float64) {
	var t float64
	for _, s := range sigs {
		if s.Hard {
			return s.HardVerdict, 1
		}
		t += s.Value * s.Weight
	}
	c := t
	if c < 0 {
		c = -c
	}
	if c > 1 {
		c = 1
	}
	if t < 0 {
		return "unfounded", c
	}
	return "plausible", c
}

func newAgent(tools ...Tool) *Agent {
	return &Agent{
		Goal:    Goal{Agent: "triage", Objective: "test", Done: ConfidenceGoal(0.85), Budget: Budget{MaxSteps: 10, MaxWall: time.Second}},
		Planner: CheapestFirstPlanner{},
		Tools:   tools,
		Fuser:   sumFuser{},
	}
}

func TestCheapestFirstOrderAndShortCircuit(t *testing.T) {
	var calls []string
	a := newAgent(
		&fakeTool{name: "t2", cost: CostModel, enabled: true, calls: &calls},
		&fakeTool{name: "t1", cost: CostGrounding, enabled: true, calls: &calls,
			sigs: []Signal{{Name: "t1.missing", Value: -1, Weight: 0.9}}},
		&fakeTool{name: "t0", cost: CostRules, enabled: true, calls: &calls},
	)
	s, tr := a.Run(context.Background(), &State{})
	if got := len(calls); got != 2 || calls[0] != "t0" || calls[1] != "t1" {
		t.Fatalf("calls = %v, want [t0 t1]", calls)
	}
	if tr.StopReason != StopGoalMet {
		t.Fatalf("stop = %s", tr.StopReason)
	}
	if s.Verdict != "unfounded" || s.Confidence < 0.85 {
		t.Fatalf("state = %+v", s)
	}
}

func TestHardSignalStops(t *testing.T) {
	var calls []string
	a := newAgent(
		&fakeTool{name: "dedup", cost: CostRules, enabled: true, calls: &calls,
			sigs: []Signal{{Name: "t0.duplicate", Hard: true, HardVerdict: "duplicate"}}},
		&fakeTool{name: "t1", cost: CostGrounding, enabled: true, calls: &calls},
	)
	s, tr := a.Run(context.Background(), &State{})
	if tr.StopReason != StopHardSignal || s.Verdict != "duplicate" || len(calls) != 1 {
		t.Fatalf("stop=%s verdict=%s calls=%v", tr.StopReason, s.Verdict, calls)
	}
}

func TestDisabledToolIsSkippedAndRecorded(t *testing.T) {
	a := newAgent(&fakeTool{name: "llm", cost: CostLLM, enabled: false})
	_, tr := a.Run(context.Background(), &State{})
	if len(tr.Steps) != 1 || tr.Steps[0].Outcome != OutcomeSkipped || tr.StopReason != StopNoToolsLeft {
		t.Fatalf("trace = %+v", tr)
	}
}

func TestToolErrorTimeoutPanicDoNotAbort(t *testing.T) {
	a := newAgent(
		&fakeTool{name: "err", cost: CostRules, enabled: true, err: errors.New("x")},
		&fakeTool{name: "slow", cost: CostGrounding, enabled: true, sleep: time.Second},
		&fakeTool{name: "panic", cost: CostModel, enabled: true, panics: true},
	)
	a.ToolTimeout = 20 * time.Millisecond
	_, tr := a.Run(context.Background(), &State{})
	want := []string{OutcomeError, OutcomeTimeout, OutcomeError}
	if len(tr.Steps) != 3 {
		t.Fatalf("steps = %+v", tr.Steps)
	}
	for i, w := range want {
		if tr.Steps[i].Outcome != w {
			t.Errorf("step %d outcome = %s, want %s", i, tr.Steps[i].Outcome, w)
		}
	}
}

func TestStepBudget(t *testing.T) {
	a := newAgent(
		&fakeTool{name: "a", cost: CostRules, enabled: true},
		&fakeTool{name: "b", cost: CostRules, enabled: true},
		&fakeTool{name: "c", cost: CostRules, enabled: true},
	)
	a.Goal.Budget.MaxSteps = 2
	_, tr := a.Run(context.Background(), &State{})
	if tr.StopReason != StopBudgetSteps || len(tr.Steps) != 2 {
		t.Fatalf("stop=%s steps=%d", tr.StopReason, len(tr.Steps))
	}
}

func TestWallBudget(t *testing.T) {
	a := newAgent(
		&fakeTool{name: "slow", cost: CostRules, enabled: true, sleep: 200 * time.Millisecond},
		&fakeTool{name: "next", cost: CostGrounding, enabled: true},
	)
	a.Goal.Budget.MaxWall = 30 * time.Millisecond
	_, tr := a.Run(context.Background(), &State{})
	if tr.StopReason != StopBudgetTime {
		t.Fatalf("stop = %s", tr.StopReason)
	}
}
