package triage

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// Near is a stored report close to the query hash.
type Near struct {
	ReportID string
	Distance int
}

// Store remembers report simhashes for T0 dedup. Postgres-backed in M4.
type Store interface {
	Near(h uint64, maxDist int) ([]Near, error)
	Add(reportID string, h uint64) error
}

// FileStore is a JSON-file store for the CLI. Linear scan: fine up to ~100k
// reports (64-bit popcount per entry); swap for a multi-index table later.
type FileStore struct {
	Path string

	mu      sync.Mutex
	loaded  bool
	entries map[string]string // report id -> hex simhash
}

func (f *FileStore) load() error {
	if f.loaded {
		return nil
	}
	f.entries = map[string]string{}
	b, err := os.ReadFile(f.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(b, &f.entries); err != nil {
			return err
		}
	}
	f.loaded = true
	return nil
}

func (f *FileStore) Near(h uint64, maxDist int) ([]Near, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.load(); err != nil {
		return nil, err
	}
	var out []Near
	for id, hx := range f.entries {
		v, err := strconv.ParseUint(hx, 16, 64)
		if err != nil {
			continue
		}
		if d := hamming(h, v); d <= maxDist {
			out = append(out, Near{ReportID: id, Distance: d})
		}
	}
	return out, nil
}

func (f *FileStore) Add(reportID string, h uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.load(); err != nil {
		return err
	}
	f.entries[reportID] = strconv.FormatUint(h, 16)
	b, err := json.MarshalIndent(f.entries, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o750); err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}
