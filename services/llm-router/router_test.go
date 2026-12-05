package llmrouter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["verdict","confidence"],
 "properties":{"verdict":{"type":"string","enum":["real","unfounded"]},"confidence":{"type":"number","minimum":0,"maximum":1},
 "reasons":{"type":"array","maxItems":3,"items":{"type":"string","maxLength":50}}}}`)

func req() Request {
	return Request{Stage: "t3", System: "sys", User: "user", Schema: testSchema, MaxTokens: 100}
}

// fake is a scripted provider.
type fake struct {
	name  string
	text  string
	err   error
	in    int
	out   int
	calls atomic.Int32
	delay time.Duration
}

func (f *fake) Name() string { return f.name }
func (f *fake) Complete(ctx context.Context, model string, r Request) (Completion, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return Completion{}, ctx.Err()
		}
	}
	return Completion{Text: f.text, InputTokens: f.in, OutputTokens: f.out}, f.err
}

func TestFallbackOnErrorAndBadSchema(t *testing.T) {
	down := &fake{name: "a", err: errors.New("connection refused")}
	bad := &fake{name: "b", text: `{"verdict":"maybe","confidence":0.5}`}
	good := &fake{name: "c", text: "```json\n{\"verdict\":\"real\",\"confidence\":0.9}\n```"}
	r := New([]Provider{down, bad, good}, map[string][]Target{"t3": {{Provider: "a", Model: "m"}, {Provider: "b", Model: "m"}, {Provider: "c", Model: "m"}}}, 0, 0)
	res, err := r.Complete(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	if res.Provider != "c" || len(res.Attempts) != 3 || res.Attempts[0].Err == "" || !strings.Contains(res.Attempts[1].Err, "enum") {
		t.Fatalf("%+v", res)
	}
}

func TestRejectsNonJSONAndExtraKeys(t *testing.T) {
	for _, txt := range []string{
		`Sure! Here is the answer: {"verdict":"real","confidence":1}`,
		`{"verdict":"real","confidence":1,"exec":"rm -rf /"}`,
		`{"verdict":"real","confidence":7}`,
		`{"verdict":"real","confidence":1} {"verdict":"unfounded","confidence":1}`,
		`{"verdict":"real","confidence":1,"reasons":["a","b","c","d"]}`,
	} {
		r := New([]Provider{&fake{name: "a", text: txt}}, map[string][]Target{"t3": {{Provider: "a", Model: "m"}}}, 0, 0)
		if _, err := r.Complete(context.Background(), req()); !errors.Is(err, ErrAllFailed) {
			t.Errorf("accepted %q: %v", txt, err)
		}
	}
}

func TestBudgetStopsPaidTargets(t *testing.T) {
	paid := &fake{name: "p", text: `{"verdict":"real","confidence":1}`, in: 1_000_000, out: 0}
	r := New([]Provider{paid}, map[string][]Target{"t3": {{Provider: "p", Model: "m", PriceInPerM: 2}}}, 1.0, 0)
	if _, err := r.Complete(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	if r.Spent() != 2 {
		t.Fatalf("spent %v", r.Spent())
	}
	q := req()
	q.User = "different"
	if _, err := r.Complete(context.Background(), q); !errors.Is(err, ErrBudget) {
		t.Fatalf("want budget error, got %v", err)
	}
	if paid.calls.Load() != 1 {
		t.Fatalf("calls %d", paid.calls.Load())
	}
}

func TestCacheByPrompt(t *testing.T) {
	f := &fake{name: "a", text: `{"verdict":"real","confidence":1}`}
	r := New([]Provider{f}, map[string][]Target{"t3": {{Provider: "a", Model: "m"}}}, 0, 8)
	a, _ := r.Complete(context.Background(), req())
	b, err := r.Complete(context.Background(), req())
	if err != nil || a.CacheHit || !b.CacheHit || f.calls.Load() != 1 {
		t.Fatalf("a=%+v b=%+v err=%v calls=%d", a, b, err, f.calls.Load())
	}
	q := req()
	q.User = "other report"
	if c, _ := r.Complete(context.Background(), q); c.CacheHit {
		t.Fatal("different prompt served from cache")
	}
}

func TestTimeoutFallsBack(t *testing.T) {
	slow := &fake{name: "s", text: `{"verdict":"real","confidence":1}`, delay: time.Second}
	fast := &fake{name: "f", text: `{"verdict":"unfounded","confidence":0.7}`}
	r := New([]Provider{slow, fast}, map[string][]Target{"t3": {{Provider: "s", Model: "m"}, {Provider: "f", Model: "m"}}}, 0, 0)
	q := req()
	q.Timeout = 20 * time.Millisecond
	res, err := r.Complete(context.Background(), q)
	if err != nil || res.Provider != "f" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestOpenAIWire(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
			t.Errorf("path %s auth %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rf := body["response_format"].(map[string]any)
		if rf["type"] != "json_schema" || body["temperature"].(float64) != 0 {
			t.Errorf("body %v", body)
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"verdict\":\"real\",\"confidence\":0.8}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	}))
	defer srv.Close()
	p := &OpenAI{ProviderName: "o", BaseURL: srv.URL + "/v1", APIKey: "k"}
	r := New([]Provider{p}, map[string][]Target{"t3": {{Provider: "o", Model: "m"}}}, 0, 0)
	res, err := r.Complete(context.Background(), req())
	if err != nil || res.InputTokens != 10 || res.OutputTokens != 5 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestOpenAIErrorBodyNotEchoed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, "SECRET-INTERNAL-DETAIL")
	}))
	defer srv.Close()
	p := &OpenAI{ProviderName: "o", BaseURL: srv.URL}
	r := New([]Provider{p}, map[string][]Target{"t3": {{Provider: "o", Model: "m"}}}, 0, 0)
	res, err := r.Complete(context.Background(), req())
	if err == nil || strings.Contains(res.Attempts[0].Err, "SECRET") {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestAnthropicWire(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "k" || r.Header.Get("anthropic-version") == "" {
			t.Errorf("path %s headers %v", r.URL.Path, r.Header)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if tc := body["tool_choice"].(map[string]any); tc["name"] != "answer" {
			t.Errorf("tool_choice %v", tc)
		}
		_, _ = io.WriteString(w, `{"content":[{"type":"tool_use","name":"answer","input":{"verdict":"unfounded","confidence":0.6}}],"stop_reason":"tool_use","usage":{"input_tokens":20,"output_tokens":7}}`)
	}))
	defer srv.Close()
	p := &Anthropic{ProviderName: "an", BaseURL: srv.URL, APIKey: "k"}
	r := New([]Provider{p}, map[string][]Target{"t3": {{Provider: "an", Model: "m"}}}, 0, 0)
	res, err := r.Complete(context.Background(), req())
	if err != nil || !strings.Contains(string(res.JSON), "unfounded") {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestConfigValidation(t *testing.T) {
	env := func(k string) string { return map[string]string{"K": "x"}[k] }
	ok := Config{Providers: map[string]ProviderConfig{"o": {Type: "openai", BaseURL: "http://x"}},
		Stages: map[string][]TargetConfig{"t3": {{Provider: "o", Model: "m"}}}}
	if _, err := FromConfig(ok, env); err != nil {
		t.Fatal(err)
	}
	bad := []Config{
		{Providers: map[string]ProviderConfig{"a": {Type: "anthropic", APIKeyEnv: "MISSING"}}, Stages: ok.Stages},
		{Providers: ok.Providers, Stages: map[string][]TargetConfig{"t3": {{Provider: "nope", Model: "m"}}}},
		{Providers: map[string]ProviderConfig{"o": {Type: "openai"}}, Stages: ok.Stages},
		{Providers: ok.Providers},
	}
	for i, c := range bad {
		if _, err := FromConfig(c, env); err == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
}
