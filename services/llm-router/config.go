package llmrouter

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the router's YAML file. API keys are never stored in it: each
// provider names the environment variable that holds its key.
type Config struct {
	BudgetUSD    float64                   `yaml:"budget_usd"`
	CacheEntries int                       `yaml:"cache_entries"`
	Providers    map[string]ProviderConfig `yaml:"providers"`
	Stages       map[string][]TargetConfig `yaml:"stages"`
}

type ProviderConfig struct {
	Type      string        `yaml:"type"` // openai | anthropic
	BaseURL   string        `yaml:"base_url"`
	APIKeyEnv string        `yaml:"api_key_env"`
	JSONMode  string        `yaml:"json_mode"` // schema | object | none (openai only)
	Timeout   time.Duration `yaml:"timeout"`
}

type TargetConfig struct {
	Provider     string  `yaml:"provider"`
	Model        string  `yaml:"model"`
	PriceInPerM  float64 `yaml:"price_in_per_m"`
	PriceOutPerM float64 `yaml:"price_out_per_m"`
}

// LoadFile reads a config file and builds a Router.
func LoadFile(path string) (*Router, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("llm config %s: %w", path, err)
	}
	return FromConfig(c, os.Getenv)
}

// FromConfig builds a Router; getenv resolves api_key_env.
func FromConfig(c Config, getenv func(string) string) (*Router, error) {
	var provs []Provider
	for name, p := range c.Providers {
		timeout := p.Timeout
		if timeout == 0 {
			timeout = 120 * time.Second
		}
		client := &http.Client{Timeout: timeout}
		key := ""
		if p.APIKeyEnv != "" {
			if key = getenv(p.APIKeyEnv); key == "" {
				return nil, fmt.Errorf("provider %s: environment variable %s is empty", name, p.APIKeyEnv)
			}
		}
		switch p.Type {
		case "openai":
			if p.BaseURL == "" {
				return nil, fmt.Errorf("provider %s: base_url is required", name)
			}
			mode := JSONMode(p.JSONMode)
			if mode == "" {
				mode = JSONSchema
			}
			if mode != JSONSchema && mode != JSONObject && mode != JSONNone {
				return nil, fmt.Errorf("provider %s: json_mode must be schema, object or none", name)
			}
			provs = append(provs, &OpenAI{ProviderName: name, BaseURL: p.BaseURL, APIKey: key, Mode: mode, Client: client})
		case "anthropic":
			if key == "" {
				return nil, fmt.Errorf("provider %s: api_key_env is required", name)
			}
			provs = append(provs, &Anthropic{ProviderName: name, BaseURL: p.BaseURL, APIKey: key, Client: client})
		default:
			return nil, fmt.Errorf("provider %s: unknown type %q (openai, anthropic)", name, p.Type)
		}
	}
	stages := map[string][]Target{}
	for stage, ts := range c.Stages {
		for _, t := range ts {
			if _, ok := c.Providers[t.Provider]; !ok {
				return nil, fmt.Errorf("stage %s: unknown provider %q", stage, t.Provider)
			}
			if t.Model == "" {
				return nil, fmt.Errorf("stage %s: model is required", stage)
			}
			stages[stage] = append(stages[stage], Target(t))
		}
	}
	if len(stages) == 0 {
		return nil, errors.New("llm config: no stages")
	}
	return New(provs, stages, c.BudgetUSD, c.CacheEntries), nil
}
