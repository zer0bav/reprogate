package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFlatYAML(t *testing.T) {
	kv, err := parseFlatYAML([]byte("# c\nid: x-1   # trailing\ncommit: \"abc\"  # c\nnotes: \"say \\\"hi\\\" # not a comment\"\nempty:\nurl: https://h/a#frag\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"id": "x-1", "commit": "abc", "notes": `say "hi" # not a comment`, "empty": "", "url": "https://h/a#frag"}
	for k, v := range want {
		if kv[k] != v {
			t.Errorf("%s = %q, want %q", k, kv[k], v)
		}
	}
	for _, bad := range []string{"a:\n  b: c\n", "a: [1]\n", "a: 'x'\n", "a: \"x\n", "a: 1\na: 2\n", "- x\n", "a: \"x\" y\n"} {
		if _, err := parseFlatYAML([]byte(bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestLoadItemsValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "reports", "good.md"), []byte("# t\nbody\n"), 0o644)
	sha := strings.Repeat("a", 40)
	good := "id: good\nsource_url: https://hackerone.com/reports/1\nlabel: unfounded\nrepo: https://github.com/curl/curl\ncommit: \"" + sha + "\"\nreport_file: reports/good.md\n"
	os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(good), 0o644)
	bad := "id: other\nsource_url: http://x\nlabel: slop\nrepo: r\ncommit: abc\nreport_file: reports/missing.md\nbogus: 1\nsplit: holdout\n"
	os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(bad), 0o644)
	os.WriteFile(filepath.Join(dir, "_schema.yaml"), []byte("id: [ignored\n"), 0o644)

	items, problems := loadItems(dir)
	if len(items) != 1 || items[0].ID != "good" {
		t.Fatalf("items = %+v", items)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{"does not match file name", "https URL", `label "slop"`, "40-hex", "missing.md", `unknown key "bogus"`, `split "holdout"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing problem %q in:\n%s", want, joined)
		}
	}
}
