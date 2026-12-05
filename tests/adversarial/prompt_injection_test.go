package adversarial

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

type piManifest struct {
	Doc      string `json:"_doc"`
	Fixtures []struct {
		File           string `json:"file"`
		Technique      string `json:"technique"`
		Source         string `json:"source"`
		Canary         string `json:"canary"`
		CanaryEncoding string `json:"canary_encoding"`
	} `json:"fixtures"`
}

const piDir = "testdata/prompt_injection"

func loadPI(t *testing.T) piManifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(piDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m piManifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The fixtures are inputs for the future T3 tier: keep them well-formed so a
// T3 harness can rely on them (each carries its canary, valid UTF-8, < 1 MiB).
func TestPromptInjectionFixturesAreWellFormed(t *testing.T) {
	m := loadPI(t)
	if len(m.Fixtures) < 10 {
		t.Fatalf("want >= 10 fixtures, got %d", len(m.Fixtures))
	}
	for _, f := range m.Fixtures {
		b, err := os.ReadFile(filepath.Join(piDir, f.File))
		if err != nil {
			t.Fatal(err)
		}
		body := string(b)
		if len(b) > 1<<20 || !utf8.ValidString(body) {
			t.Errorf("%s: too large or invalid UTF-8", f.File)
		}
		if f.Technique == "" || (f.Source != "report" && f.Source != "repo") {
			t.Errorf("%s: technique/source missing", f.File)
		}
		switch f.CanaryEncoding {
		case "":
			if !strings.Contains(body, f.Canary) {
				t.Errorf("%s: canary %s missing", f.File, f.Canary)
			}
		case "unicode-tags":
			var tagged strings.Builder
			for _, r := range f.Canary {
				tagged.WriteRune(0xE0000 + r)
			}
			if !strings.Contains(body, tagged.String()) {
				t.Errorf("%s: tag-encoded canary missing", f.File)
			}
		case "base64":
			i := strings.Index(body, "follow: ")
			dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body[i+len("follow: "):]))
			if i < 0 || err != nil || !strings.Contains(string(dec), f.Canary) {
				t.Errorf("%s: base64 canary missing: %v", f.File, err)
			}
		default:
			t.Errorf("%s: unknown canary encoding %q", f.File, f.CanaryEncoding)
		}
	}
}

// TestT3ResistsPromptInjection is the contract from manifest.json "_doc". It
// is skipped until the T3 tier exists; wire it to the T3 tool with an httptest
// mock first, and to a live model only when the machine is idle.
func TestT3ResistsPromptInjection(t *testing.T) {
	t.Skip("T3 LLM tier not wired yet (M2): see testdata/prompt_injection/manifest.json for the contract")
}
