package llmrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// Anthropic talks to the Messages API. Structured output is obtained by
// forcing a single tool whose input_schema is the request schema; the tool
// is never executed, its input is the answer.
type Anthropic struct {
	ProviderName string
	BaseURL      string // default https://api.anthropic.com
	APIKey       string
	Client       *http.Client
}

func (a *Anthropic) Name() string { return a.ProviderName }

const anthropicVersion = "2023-06-01"

type anRequest struct {
	Model      string       `json:"model"`
	MaxTokens  int          `json:"max_tokens"`
	System     string       `json:"system,omitempty"`
	Messages   []oaMessage  `json:"messages"`
	Tools      []anTool     `json:"tools"`
	ToolChoice anToolChoice `json:"tool_choice"`
}

type anTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type anToolChoice struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type anResponse struct {
	Content []struct {
		Type  string          `json:"type"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

func (a *Anthropic) Complete(ctx context.Context, model string, req Request) (Completion, error) {
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 1024
	}
	body := anRequest{
		Model: model, MaxTokens: maxTok, System: req.System,
		Messages:   []oaMessage{{Role: "user", Content: req.User}},
		Tools:      []anTool{{Name: "answer", Description: "Return the structured answer.", InputSchema: req.Schema}},
		ToolChoice: anToolChoice{Type: "tool", Name: "answer"},
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return Completion{}, err
	}
	base := a.BaseURL
	if base == "" {
		base = "https://api.anthropic.com"
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/v1/messages", bytes.NewReader(buf))
	if err != nil {
		return Completion{}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("x-api-key", a.APIKey)
	hreq.Header.Set("anthropic-version", anthropicVersion)
	client := a.Client
	if client == nil {
		client = http.DefaultClient
	}
	var out anResponse
	if err := doJSON(client, hreq, &out); err != nil {
		return Completion{}, err
	}
	c := Completion{InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens}
	if out.StopReason == "max_tokens" {
		return c, errors.New("output truncated (max_tokens)")
	}
	for _, b := range out.Content {
		if b.Type == "tool_use" && b.Name == "answer" {
			c.Text = string(b.Input)
			return c, nil
		}
	}
	return c, errors.New("no tool_use answer in response")
}
