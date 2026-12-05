// Package llmrouter is ReproGate's provider-agnostic LLM gateway.
//
// A stage ("t3_assess", later "repro_plan", "critic") maps to an ordered
// chain of provider/model targets. Complete tries them in order and falls
// back on transport errors, timeouts, refusals and schema-invalid output.
// Every answer must be JSON that validates against the request's schema:
// free text never leaves the router. Spend is capped per Router; identical
// requests are served from a cache keyed by a hash of the full prompt.
//
// LLMs are optional: with no config the pipeline runs zero-LLM.
package llmrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Request is one structured completion.
type Request struct {
	Stage     string
	System    string
	User      string          // already sanitized and delimited by the caller
	Schema    json.RawMessage // JSON Schema (subset, see schema.go) the answer must satisfy
	MaxTokens int
	Timeout   time.Duration
	Tenant    string
}

// Response is a validated answer.
type Response struct {
	JSON         json.RawMessage `json:"-"`
	Provider     string          `json:"provider"`
	Model        string          `json:"model"`
	InputTokens  int             `json:"input_tokens"`
	OutputTokens int             `json:"output_tokens"`
	CostUSD      float64         `json:"cost_usd"`
	CacheHit     bool            `json:"cache_hit"`
	Duration     time.Duration   `json:"duration"`
	Attempts     []Attempt       `json:"attempts,omitempty"`
}

// Attempt records one target tried, for the audit trace.
type Attempt struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Err      string `json:"error,omitempty"`
}

// Completion is what a provider returns before validation.
type Completion struct {
	Text         string
	InputTokens  int
	OutputTokens int
}

// Provider is one backend API.
type Provider interface {
	Name() string
	Complete(ctx context.Context, model string, req Request) (Completion, error)
}

// Target is one step of a stage's fallback chain.
type Target struct {
	Provider string
	Model    string
	// Prices in USD per million tokens (0 for local models).
	PriceInPerM  float64
	PriceOutPerM float64
}

var (
	ErrNoStage     = errors.New("llm-router: stage not configured")
	ErrBudget      = errors.New("llm-router: budget exhausted")
	ErrAllFailed   = errors.New("llm-router: every target failed")
	ErrBadResponse = errors.New("llm-router: response does not match schema")
)

// Router dispatches requests to provider chains.
type Router struct {
	providers map[string]Provider
	stages    map[string][]Target
	budgetUSD float64 // 0 = unlimited

	mu    sync.Mutex
	spent float64
	cache *lru
	now   func() time.Time
}

// New builds a router. cacheEntries <= 0 disables the cache.
func New(providers []Provider, stages map[string][]Target, budgetUSD float64, cacheEntries int) *Router {
	r := &Router{
		providers: map[string]Provider{},
		stages:    stages,
		budgetUSD: budgetUSD,
		now:       time.Now,
	}
	for _, p := range providers {
		r.providers[p.Name()] = p
	}
	if cacheEntries > 0 {
		r.cache = newLRU(cacheEntries)
	}
	return r
}

// HasStage reports whether a stage has at least one target.
func (r *Router) HasStage(stage string) bool { return r != nil && len(r.stages[stage]) > 0 }

// Spent returns the USD spent so far.
func (r *Router) Spent() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.spent
}

func cacheKey(t Target, req Request) string {
	h := sha256.New()
	for _, s := range []string{t.Provider, t.Model, req.Stage, req.Tenant, req.System, req.User, string(req.Schema), fmt.Sprint(req.MaxTokens)} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Complete runs the stage's chain until one target returns schema-valid JSON.
func (r *Router) Complete(ctx context.Context, req Request) (Response, error) {
	chain := r.stages[req.Stage]
	if len(chain) == 0 {
		return Response{}, ErrNoStage
	}
	schema, err := ParseSchema(req.Schema)
	if err != nil {
		return Response{}, fmt.Errorf("llm-router: bad schema: %w", err)
	}
	start := r.now()
	var attempts []Attempt
	for _, t := range chain {
		key := cacheKey(t, req)
		if r.cache != nil {
			if hit, ok := r.cache.get(key); ok {
				hit.CacheHit, hit.Duration, hit.CostUSD = true, r.now().Sub(start), 0
				hit.Attempts = append(attempts, Attempt{Provider: t.Provider, Model: t.Model})
				return hit, nil
			}
		}
		p, ok := r.providers[t.Provider]
		if !ok {
			attempts = append(attempts, Attempt{t.Provider, t.Model, "provider not configured"})
			continue
		}
		if r.budgetUSD > 0 && (t.PriceInPerM > 0 || t.PriceOutPerM > 0) && r.Spent() >= r.budgetUSD {
			attempts = append(attempts, Attempt{t.Provider, t.Model, ErrBudget.Error()})
			continue
		}
		cctx, cancel := ctx, context.CancelFunc(func() {})
		if req.Timeout > 0 {
			cctx, cancel = context.WithTimeout(ctx, req.Timeout)
		}
		c, err := p.Complete(cctx, t.Model, req)
		cancel()
		cost := float64(c.InputTokens)*t.PriceInPerM/1e6 + float64(c.OutputTokens)*t.PriceOutPerM/1e6
		r.mu.Lock()
		r.spent += cost // failed calls still cost money
		r.mu.Unlock()
		if err != nil {
			attempts = append(attempts, Attempt{t.Provider, t.Model, short(err.Error())})
			if ctx.Err() != nil {
				break // caller gave up: do not burn the rest of the chain
			}
			continue
		}
		js, err := extractJSON(c.Text)
		if err == nil {
			err = schema.Validate(js)
		}
		if err != nil {
			attempts = append(attempts, Attempt{t.Provider, t.Model, fmt.Sprintf("%v: %s", ErrBadResponse, short(err.Error()))})
			continue
		}
		res := Response{JSON: js, Provider: t.Provider, Model: t.Model, InputTokens: c.InputTokens,
			OutputTokens: c.OutputTokens, CostUSD: cost, Duration: r.now().Sub(start)}
		if r.cache != nil {
			r.cache.put(key, res)
		}
		res.Attempts = append(attempts, Attempt{Provider: t.Provider, Model: t.Model})
		return res, nil
	}
	if ctx.Err() != nil {
		return Response{Attempts: attempts}, ctx.Err()
	}
	if len(attempts) > 0 && strings.Contains(attempts[len(attempts)-1].Err, ErrBudget.Error()) {
		return Response{Attempts: attempts}, ErrBudget
	}
	return Response{Attempts: attempts}, ErrAllFailed
}

// extractJSON accepts a bare JSON object, optionally wrapped in a ``` fence
// (some local models add one even in JSON mode). Anything else is rejected.
func extractJSON(s string) (json.RawMessage, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		s = strings.TrimPrefix(s, "```json")
		s = strings.TrimPrefix(s, "```")
		s = strings.TrimSuffix(strings.TrimSpace(s), "```")
		s = strings.TrimSpace(s)
	}
	if !strings.HasPrefix(s, "{") {
		return nil, errors.New("not a JSON object")
	}
	var v map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after JSON object")
	}
	return json.RawMessage(s), nil
}

func short(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// ---------------------------------------------------------------- cache

type lru struct {
	mu    sync.Mutex
	cap   int
	items map[string]Response
	order []string
}

func newLRU(n int) *lru { return &lru{cap: n, items: map[string]Response{}} }

func (c *lru) get(k string) (Response, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.items[k]
	if ok {
		c.touch(k)
	}
	return v, ok
}

func (c *lru) put(k string, v Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[k]; !ok && len(c.items) >= c.cap {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.items, oldest)
	}
	c.items[k] = v
	c.touch(k)
}

func (c *lru) touch(k string) {
	for i, o := range c.order {
		if o == k {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	c.order = append(c.order, k)
}
