package triage

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/reprogate/reprogate/internal/engineclient"
	"github.com/reprogate/reprogate/pkg/agent"
	llmrouter "github.com/reprogate/reprogate/services/llm-router"
	"github.com/reprogate/reprogate/services/verdict"
)

// Version of the triage logic, recorded in every verdict.
const Version = "m1-dev"

// Report is the minimal report the pipeline needs (proto Report later).
type Report struct {
	ID    string
	Title string
	Body  string
}

// Checkout pins the source the report is checked against.
type Checkout struct {
	RepoKey      string
	Commit       string
	WorktreePath string
	CloneMS      uint32
	CheckoutMS   uint32
	CacheHit     bool // worktree already existed
}

// Pipeline is the TriageAgent factory.
type Pipeline struct {
	Engine engineclient.Engine
	Store  Store // optional dedup store
	Fusion verdict.Config
	Tau    float64       // goal confidence; 0 = 0.85
	Wall   time.Duration // budget; 0 = 30s (covers a cold index build)
	// AddToStore records the report's simhash after triage.
	AddToStore bool
	// LLM enables T3 when it has a "t3_assess" stage; nil = zero-LLM.
	LLM        *llmrouter.Router
	LLMTimeout time.Duration // per T3 call; 0 = 90s
}

// Result is the CLI/bench JSON. Field names match the proto Verdict where they overlap.
type Result struct {
	ReportID       string                   `json:"report_id"`
	Verdict        string                   `json:"verdict"`
	Confidence     float64                  `json:"confidence"`
	PReal          float64                  `json:"p_real"`
	Summary        string                   `json:"summary"`
	RequiresHuman  bool                     `json:"requires_human_confirmation"`
	Signals        []agent.Signal           `json:"signals"`
	References     []engineclient.Reference `json:"references"`
	LatenciesUS    map[string]int64         `json:"latencies_us"` // per tier
	TotalUS        int64                    `json:"total_us"`
	CloneMS        uint32                   `json:"clone_ms"`    // network, excluded from tier latency
	CheckoutMS     uint32                   `json:"checkout_ms"` // worktree prep, excluded too
	WorktreeHit    bool                     `json:"worktree_cache_hit"`
	Index          *engineclient.IndexInfo  `json:"index,omitempty"`
	Simhash        string                   `json:"simhash,omitempty"`
	NearDuplicates []string                 `json:"near_duplicates,omitempty"`
	LLM            *LLMFact                 `json:"llm,omitempty"`
	Trace          TraceJSON                `json:"trace"`
	EngineVersion  string                   `json:"engine_version"`
}

// TraceJSON is the audit trail of the TriageAgent run.
type TraceJSON struct {
	Goal       string     `json:"goal"`
	StopReason string     `json:"stop_reason"`
	Steps      []StepJSON `json:"steps"`
}

// StepJSON is one agent step.
type StepJSON struct {
	Index           int      `json:"index"`
	Tool            string   `json:"tool"`
	Tier            string   `json:"tier"`
	Reason          string   `json:"planner_reason"`
	Outcome         string   `json:"outcome"`
	Error           string   `json:"error,omitempty"`
	DurationUS      int64    `json:"duration_us"`
	SignalIDs       []string `json:"signal_ids,omitempty"`
	ConfidenceAfter float64  `json:"confidence_after"`
}

var toolTier = map[string]string{
	"t0_dedup": "t0", "t0_rules": "t0", "t1_grounding": "t1", "t2_classifier": "t2", "t3_llm": "t3", "t4_sandbox": "t4",
}

// triageGoal is ConfidenceGoal plus one rule: with a checkout available, a
// slop verdict (hallucinated/unfounded) is never reached on text style alone;
// the grounding step must have produced source evidence first. Style rules
// misfire on genuine reports written with LLM help.
func triageGoal(tau float64, haveCheckout bool) func(*agent.State) bool {
	confident := agent.ConfidenceGoal(tau)
	return func(s *agent.State) bool {
		if !confident(s) {
			return false
		}
		if haveCheckout && (s.Verdict == verdict.Hallucinated || s.Verdict == verdict.Unfounded) {
			_, grounded := s.Facts[FactReferences]
			return grounded
		}
		return true
	}
}

// Run triages one report. co may be nil (no repo): grounding is then skipped
// and the verdict leans on text signals only.
func (p *Pipeline) Run(ctx context.Context, r Report, co *Checkout) Result {
	tau := p.Tau
	if tau == 0 {
		tau = 0.85
	}
	wall := p.Wall
	if wall == 0 {
		wall = 30 * time.Second
	}
	// Proto3 strings must be valid UTF-8: one stray byte would make every
	// engine call fail to marshal and silently disable T0-T2.
	in := &input{title: strings.ToValidUTF8(r.Title, "\uFFFD"), body: strings.ToValidUTF8(r.Body, "\uFFFD")}
	llmTimeout := p.LLMTimeout
	if llmTimeout == 0 {
		llmTimeout = 90 * time.Second
	}
	fuser := verdict.New(p.Fusion)

	a := &agent.Agent{
		Goal: agent.Goal{
			Agent:     "triage",
			Objective: "reach a verdict with confidence >= " + strconv.FormatFloat(tau, 'f', 2, 64) + " at minimum cost",
			Done:      triageGoal(tau, co != nil),
			Budget:    agent.Budget{MaxSteps: 8, MaxWall: wall},
		},
		Planner: agent.CheapestFirstPlanner{},
		Fuser:   fuser,
		Tools: []agent.Tool{
			&dedupTool{eng: p.Engine, in: in, store: p.Store},
			&rulesTool{eng: p.Engine, in: in},
			&groundingTool{eng: p.Engine, in: in, checkout: co},
			&classifierTool{eng: p.Engine, in: in},
			&llmTool{router: p.LLM, in: in, timeout: llmTimeout},
			disabledTool{name: "t4_sandbox", cost: agent.CostSandbox},
		},
	}
	// The grounding tool can need a cold index build; give it the whole budget.
	a.ToolTimeout = wall

	st, tr := a.Run(ctx, &agent.State{ReportID: r.ID})
	ex := fuser.Explain(st.Signals)

	res := Result{
		ReportID:      r.ID,
		Verdict:       ex.Kind,
		Confidence:    ex.Confidence,
		PReal:         ex.PReal,
		Summary:       verdict.Summary(ex, st.Signals),
		RequiresHuman: true,
		Signals:       st.Signals,
		LatenciesUS:   map[string]int64{},
		TotalUS:       tr.Total.Microseconds(),
		EngineVersion: Version,
		Trace:         TraceJSON{Goal: tr.Goal, StopReason: tr.StopReason},
	}
	if co != nil {
		res.CloneMS, res.CheckoutMS, res.WorktreeHit = co.CloneMS, co.CheckoutMS, co.CacheHit
	}
	if refs, ok := st.Facts[FactReferences].([]engineclient.Reference); ok {
		res.References = refs
	}
	if idx, ok := st.Facts[FactIndex].(engineclient.IndexInfo); ok {
		res.Index = &idx
	}
	if h, ok := st.Facts[FactSimhash].(string); ok {
		res.Simhash = h
	}
	if ids, ok := st.Facts[FactNearDups].([]string); ok {
		res.NearDuplicates = ids
	}
	if f, ok := st.Facts[FactLLM].(LLMFact); ok {
		res.LLM = &f
	}
	for _, s := range tr.Steps {
		tier := toolTier[s.Tool]
		if s.Outcome != agent.OutcomeSkipped {
			res.LatenciesUS[tier] += s.Duration.Microseconds()
		}
		res.Trace.Steps = append(res.Trace.Steps, StepJSON{
			Index: s.Index, Tool: s.Tool, Tier: tier, Reason: s.Reason, Outcome: s.Outcome, Error: s.Err,
			DurationUS: s.Duration.Microseconds(), SignalIDs: s.SignalIDs, ConfidenceAfter: s.ConfidenceAfter,
		})
	}

	if p.AddToStore && p.Store != nil && res.Simhash != "" {
		if h, err := strconv.ParseUint(res.Simhash, 16, 64); err == nil {
			_ = p.Store.Add(r.ID, h)
		}
	}
	return res
}
