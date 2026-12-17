// Package store keeps the little the console remembers across a restart: the
// last `verify` result per workspace. Display only —
// nothing decides on it. One file, keyed by name inside it, so no path is ever
// built from a workspace name.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Verify is one run of `vscbox verify`, as the console shows it.
type Verify struct {
	At     time.Time         `json:"at"`
	Code   int               `json:"code"`
	Class  string            `json:"class"`
	Reason string            `json:"reason,omitempty"`
	Checks []json.RawMessage `json:"checks"`
}

// Store is safe for concurrent use; its lock guards memory and one small file
// write, never a request.
type Store struct {
	path string
	mu   sync.Mutex
	last map[string]Verify
}

// Open reads dir/verify.json if it exists.
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "verify.json"), last: map[string]Verify{}}
	b, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		_ = json.Unmarshal(b, &s.last) // a damaged cache is only a forgotten result
	}
	return s, nil
}

// Path is the file the results are kept in.
func (s *Store) Path() string { return s.path }

// Last returns the last result for a workspace, if any.
func (s *Store) Last(name string) (Verify, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.last[name]
	return v, ok
}

// Put records a result and writes the file by rename, mode 0600.
func (s *Store) Put(name string, v Verify) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last[name] = v
	b, err := json.Marshal(s.last)
	if err != nil {
		return err
	}
	tmp := s.path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
