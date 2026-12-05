package llmrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxBody bounds provider responses.
const maxBody = 4 << 20

// JSONMode selects how structured output is requested from an
// OpenAI-compatible server.
type JSONMode string

const (
	JSONSchema JSONMode = "schema" // response_format json_schema (OpenAI, vLLM, recent Ollama)
	JSONObject JSONMode = "object" // response_format json_object, schema only in the prompt
	JSONNone   JSONMode = "none"   // plain prompt; the router still validates
)

// OpenAI talks to any OpenAI-compatible /chat/completions endpoint:
// OpenAI, OpenRouter, Groq, Together, DeepSeek, vLLM, Ollama (/v1),
// llama.cpp server, LM Studio.
type OpenAI struct {
	ProviderName string
	BaseURL      string // e.g. http://127.0.0.1:11434/v1
	APIKey       string // empty for local servers
	Mode         JSONMode
	Client       *http.Client
}

func (o *OpenAI) Name() string { return o.ProviderName }

type oaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type oaRequest struct {
	Model          string      `json:"model"`
	Messages       []oaMessage `json:"messages"`
	MaxTokens      int         `json:"max_tokens,omitempty"`
	Temperature    float64     `json:"temperature"`
	ResponseFormat *oaFormat   `json:"response_format,omitempty"`
	Stream         bool        `json:"stream"`
}

type oaFormat struct {
	Type       string        `json:"type"`
	JSONSchema *oaJSONSchema `json:"json_schema,omitempty"`
}

type oaJSONSchema struct {
	Name   string          `json:"name"`
	Schema json.RawMessage `json:"schema"`
	Strict bool            `json:"strict"`
}

type oaResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
			Refusal string `json:"refusal"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

func (o *OpenAI) Complete(ctx context.Context, model string, req Request) (Completion, error) {
	system := req.System
	body := oaRequest{Model: model, MaxTokens: req.MaxTokens, Temperature: 0}
	switch o.Mode {
	case JSONObject, JSONNone:
		system += "\n\nAnswer with one JSON object matching this JSON Schema and nothing else:\n" + string(req.Schema)
		if o.Mode == JSONObject {
			body.ResponseFormat = &oaFormat{Type: "json_object"}
		}
	default:
		body.ResponseFormat = &oaFormat{Type: "json_schema",
			JSONSchema: &oaJSONSchema{Name: "answer", Schema: req.Schema, Strict: true}}
	}
	body.Messages = []oaMessage{{Role: "system", Content: system}, {Role: "user", Content: req.User}}
	buf, err := json.Marshal(body)
	if err != nil {
		return Completion{}, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.BaseURL, "/")+"/chat/completions", bytes.NewReader(buf))
	if err != nil {
		return Completion{}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	var out oaResponse
	if err := doJSON(o.client(), hreq, &out); err != nil {
		return Completion{}, err
	}
	c := Completion{InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens}
	if len(out.Choices) == 0 {
		return c, errors.New("no choices in response")
	}
	ch := out.Choices[0]
	if ch.Message.Refusal != "" {
		return c, errors.New("model refused")
	}
	if ch.FinishReason == "length" {
		return c, errors.New("output truncated (max_tokens)")
	}
	c.Text = ch.Message.Content
	return c, nil
}

func (o *OpenAI) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return http.DefaultClient
}

// doJSON sends a request and decodes a bounded JSON response. Error bodies are
// not echoed: they can contain prompt text or provider internals.
func doJSON(c *http.Client, req *http.Request, out any) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxBody {
		return errors.New("provider response too large")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("provider HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(body, out)
}
