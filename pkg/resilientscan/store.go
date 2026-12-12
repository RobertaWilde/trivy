package resilientscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Store persists run checkpoints.
type Store interface {
	Load(ctx context.Context, runID string) (*State, error)
	Save(ctx context.Context, state *State) error
}

// RunLocker should be implemented by stores shared between Scanner instances.
// It lets them serialize the same run while keeping different runs concurrent.
type RunLocker interface {
	LockRun(runID string) func()
}

// StoreWithDelete is implemented by stores that can remove a completed run.
type StoreWithDelete interface {
	Delete(ctx context.Context, runID string) error
}

var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidateRunID verifies that a run ID is safe to use as a checkpoint key.
func ValidateRunID(runID string) error {
	if !runIDPattern.MatchString(runID) {
		return fmt.Errorf("%w: %q", ErrInvalidRunID, runID)
	}
	return nil
}

// FileStore writes one atomically replaced JSON checkpoint per run.
//
// Writes go to a temporary file in the same directory, are synced, and are
// renamed over the previous checkpoint. A crash therefore leaves either the
// old complete checkpoint or the new complete checkpoint, never a torn JSON
// document. Corrupt checkpoints are reported as errors instead of being
// silently discarded, because silently starting over could hide findings.
type FileStore struct {
	dir   string
	mu    sync.RWMutex
	locks keyedMutex
}

// NewFileStore creates (and opens) a checkpoint directory.
func NewFileStore(dir string) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty checkpoint directory", ErrInvalidConfig)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create checkpoint directory %s: %w", dir, err)
	}
	return &FileStore{dir: dir}, nil
}

// Dir returns the checkpoint root.
func (s *FileStore) Dir() string {
	return s.dir
}

// RunPath returns the checkpoint path for runID.
func (s *FileStore) RunPath(runID string) (string, error) {
	if err := ValidateRunID(runID); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, runID+".json"), nil
}

// LockRun serializes writers for the same run.
func (s *FileStore) LockRun(runID string) func() {
	return s.locks.Lock(runID)
}

// Load reads a checkpoint.
func (s *FileStore) Load(ctx context.Context, runID string) (*State, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := s.RunPath(runID)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	data, err := os.ReadFile(path)
	s.mu.RUnlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read checkpoint %s: %w", path, err)
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode checkpoint %s: %w", path, err)
	}
	if state.Version != StateVersion {
		return nil, fmt.Errorf("%w: checkpoint version %d", ErrSpecMismatch, state.Version)
	}
	if state.RunID != runID {
		return nil, fmt.Errorf("%w: checkpoint run ID %q", ErrSpecMismatch, state.RunID)
	}
	if state.Units == nil {
		return nil, fmt.Errorf("decode checkpoint %s: missing units", path)
	}
	return state.Clone(), nil
}

// Save atomically replaces the checkpoint for state.RunID.
func (s *FileStore) Save(ctx context.Context, state *State) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if state == nil {
		return fmt.Errorf("%w: nil state", ErrInvalidConfig)
	}
	path, err := s.RunPath(state.RunID)
	if err != nil {
		return err
	}
	data, err := json.Marshal(state.Clone())
	if err != nil {
		return fmt.Errorf("encode checkpoint %s: %w", path, err)
	}
	data = append(data, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(path, data, 0o600)
}

// Delete removes a checkpoint.
func (s *FileStore) Delete(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := s.RunPath(runID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete checkpoint %s: %w", path, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary checkpoint for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporary checkpoint for %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary checkpoint for %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary checkpoint for %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary checkpoint for %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace checkpoint %s: %w", path, err)
	}
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// MemoryStore is an in-process Store useful for tests and short-lived scans.
type MemoryStore struct {
	mu    sync.RWMutex
	locks keyedMutex
	runs  map[string]*State
}

// NewMemoryStore creates an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{runs: make(map[string]*State)}
}

// LockRun serializes writers for the same run.
func (s *MemoryStore) LockRun(runID string) func() {
	return s.locks.Lock(runID)
}

// Load returns a deep copy of a checkpoint.
func (s *MemoryStore) Load(ctx context.Context, runID string) (*State, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	state, ok := s.runs[runID]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	return state.Clone(), nil
}

// Save stores a deep copy of a checkpoint.
func (s *MemoryStore) Save(ctx context.Context, state *State) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if state == nil {
		return fmt.Errorf("%w: nil state", ErrInvalidConfig)
	}
	if err := ValidateRunID(state.RunID); err != nil {
		return err
	}
	s.mu.Lock()
	s.runs[state.RunID] = state.Clone()
	s.mu.Unlock()
	return nil
}

// Delete removes a checkpoint.
func (s *MemoryStore) Delete(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.runs, runID)
	s.mu.Unlock()
	return nil
}

// Len returns the number of stored runs.
func (s *MemoryStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.runs)
}
