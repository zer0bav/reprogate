package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Verdict kinds (docs/architecture.md, "Verdicts").
var verdictKinds = []string{"reproduced", "plausible", "unfounded", "hallucinated", "duplicate", "out_of_scope", "needs_human"}

func isKind(s string) bool {
	for _, k := range verdictKinds {
		if k == s {
			return true
		}
	}
	return false
}

// Item is one labeled bench entry (bench/data/<id>.yaml, see _schema.yaml).
type Item struct {
	ID          string `json:"id"`
	SourceURL   string `json:"source_url"`
	Label       string `json:"label"`
	Repo        string `json:"repo"`
	Commit      string `json:"commit"`
	CommitRef   string `json:"commit_ref,omitempty"`
	FixCommit   string `json:"fix_commit,omitempty"`
	ReportFile  string `json:"report_file"`
	Title       string `json:"title,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	DisclosedAt string `json:"disclosed_at,omitempty"`
	TrueLabel   string `json:"true_label,omitempty"`
	LabeledBy   string `json:"labeled_by,omitempty"`
	Notes       string `json:"notes,omitempty"`
	// Split is train, dev or test. test is held out: never used to tune weights or train models.
	Split string `json:"split,omitempty"`

	path       string // yaml file
	reportPath string // absolute report path
}

var (
	hex40   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	keyLine = regexp.MustCompile(`^([a-z_][a-z0-9_]*):(?:\s+(.*))?$`)
)

// parseFlatYAML parses the flat subset used by bench items: one "key: value" per line,
// comments and blank lines ignored. A value is either a JSON-style double-quoted string
// or bare text with an optional trailing " # comment". Anything else (nesting, lists,
// block scalars, single quotes) is rejected so mistakes fail loudly instead of parsing wrong.
func parseFlatYAML(data []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if line != trimmed {
			return nil, fmt.Errorf("line %d: indented content is not supported (flat key: value only)", n)
		}
		m := keyLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("line %d: expected 'key: value'", n)
		}
		key, raw := m[1], strings.TrimSpace(m[2])
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", n, key)
		}
		val, err := parseScalar(raw)
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", n, key, err)
		}
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseScalar(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	switch raw[0] {
	case '"':
		// Find the closing quote (honouring escapes), allow a trailing comment after it.
		end := -1
		for i := 1; i < len(raw); i++ {
			if raw[i] == '\\' {
				i++
				continue
			}
			if raw[i] == '"' {
				end = i
				break
			}
		}
		if end < 0 {
			return "", fmt.Errorf("unterminated double-quoted string")
		}
		rest := strings.TrimSpace(raw[end+1:])
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return "", fmt.Errorf("unexpected text after quoted string: %q", rest)
		}
		var s string
		if err := json.Unmarshal([]byte(raw[:end+1]), &s); err != nil {
			return "", fmt.Errorf("bad double-quoted string: %w", err)
		}
		return s, nil
	case '\'', '[', '{', '|', '>', '&', '*', '!':
		return "", fmt.Errorf("unsupported YAML syntax %q (use bare text or a double-quoted string)", raw[:1])
	}
	if i := strings.Index(raw, " #"); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw), nil
}

var itemKeys = map[string]bool{"id": true, "source_url": true, "label": true, "repo": true, "commit": true,
	"commit_ref": true, "fix_commit": true, "report_file": true, "title": true, "created_at": true,
	"disclosed_at": true, "true_label": true, "labeled_by": true, "notes": true, "split": true}

// loadItem parses and validates one item file. dataDir is the bench/data directory.
func loadItem(path, dataDir string) (Item, []error) {
	var it Item
	it.path = path
	b, err := os.ReadFile(path)
	if err != nil {
		return it, []error{err}
	}
	kv, err := parseFlatYAML(b)
	if err != nil {
		return it, []error{err}
	}
	var errs []error
	for k := range kv {
		if !itemKeys[k] {
			errs = append(errs, fmt.Errorf("unknown key %q", k))
		}
	}
	it.ID, it.SourceURL, it.Label, it.Repo = kv["id"], kv["source_url"], kv["label"], kv["repo"]
	it.Commit, it.CommitRef, it.FixCommit, it.ReportFile = kv["commit"], kv["commit_ref"], kv["fix_commit"], kv["report_file"]
	it.Title, it.CreatedAt, it.DisclosedAt = kv["title"], kv["created_at"], kv["disclosed_at"]
	it.TrueLabel, it.LabeledBy, it.Notes = kv["true_label"], kv["labeled_by"], kv["notes"]
	it.Split = kv["split"]
	errs = append(errs, it.validate(path, dataDir)...)
	return it, errs
}

func (it *Item) validate(path, dataDir string) []error {
	var errs []error
	req := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("missing required field %q", name))
		}
	}
	req("id", it.ID)
	req("source_url", it.SourceURL)
	req("label", it.Label)
	req("repo", it.Repo)
	req("commit", it.Commit)
	req("report_file", it.ReportFile)
	if it.ID != "" && strings.TrimSuffix(filepath.Base(path), ".yaml") != it.ID {
		errs = append(errs, fmt.Errorf("id %q does not match file name %s", it.ID, filepath.Base(path)))
	}
	if it.SourceURL != "" && !strings.HasPrefix(it.SourceURL, "https://") {
		errs = append(errs, fmt.Errorf("source_url must be an https URL"))
	}
	if it.Label != "" && !isKind(it.Label) {
		errs = append(errs, fmt.Errorf("label %q is not one of %v", it.Label, verdictKinds))
	}
	if it.TrueLabel != "" && !isKind(it.TrueLabel) {
		errs = append(errs, fmt.Errorf("true_label %q is not one of %v", it.TrueLabel, verdictKinds))
	}
	switch it.Split {
	case "", "train", "dev", "test":
	default:
		errs = append(errs, fmt.Errorf("split %q is not one of train, dev, test", it.Split))
	}
	if it.Commit != "" && !hex40.MatchString(it.Commit) {
		errs = append(errs, fmt.Errorf("commit %q is not a 40-hex SHA", it.Commit))
	}
	if it.FixCommit != "" && !hex40.MatchString(it.FixCommit) {
		errs = append(errs, fmt.Errorf("fix_commit %q is not a 40-hex SHA", it.FixCommit))
	}
	if it.ReportFile != "" {
		clean := filepath.ToSlash(filepath.Clean(it.ReportFile))
		if filepath.IsAbs(it.ReportFile) || clean == ".." || strings.HasPrefix(clean, "../") {
			errs = append(errs, fmt.Errorf("report_file must be relative to bench/data without '..'"))
		} else {
			it.reportPath = filepath.Join(dataDir, it.ReportFile)
			if st, err := os.Stat(it.reportPath); err != nil {
				errs = append(errs, fmt.Errorf("report_file: %w", err))
			} else if st.Size() == 0 {
				errs = append(errs, fmt.Errorf("report_file %s is empty", it.ReportFile))
			}
		}
	}
	return errs
}

// loadItems reads every <id>.yaml directly under dataDir (skipping _*.yaml and subdirectories).
// It returns all items that parsed plus one error string per problem, prefixed with the file name.
func loadItems(dataDir string) ([]Item, []string) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return nil, []string{err.Error()}
	}
	var items []Item
	var problems []string
	ids := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".yaml") || strings.HasPrefix(name, "_") {
			continue
		}
		it, errs := loadItem(filepath.Join(dataDir, name), dataDir)
		for _, err := range errs {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
		}
		if it.ID != "" {
			if prev, dup := ids[it.ID]; dup {
				problems = append(problems, fmt.Sprintf("%s: duplicate id %q (also in %s)", name, it.ID, prev))
			}
			ids[it.ID] = name
		}
		if len(errs) == 0 {
			items = append(items, it)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	if len(items) == 0 && len(problems) == 0 {
		problems = append(problems, fmt.Sprintf("no items found in %s", dataDir))
	}
	return items, problems
}
