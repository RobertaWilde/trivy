package sla

import (
	"sync"
	"time"

	"golang.org/x/xerrors"
)

// ErrFindingNotFound is returned when the referenced finding does not exist.
var ErrFindingNotFound = xerrors.New("finding not found")

// Store holds the two SLA tables:
//
//   - findings: finding -> {deadline, current state} ("发现-时限-当前状态")
//   - history:  finding -> ordered migration records ("迁移历史", append-only)
//
// All mutations are serialized by a single mutex so that concurrent
// migrations of the same finding are applied atomically: the check of the
// current state and the append of the audit record happen under one lock.
type Store struct {
	mu        sync.RWMutex
	findings  map[string]*Finding
	histories map[string][]TransitionRecord
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{
		findings:  make(map[string]*Finding),
		histories: make(map[string][]TransitionRecord),
	}
}

// Register inserts a new finding. It returns an error if the ID is taken.
func (s *Store) Register(f Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.findings[f.ID]; ok {
		return xerrors.Errorf("finding %q already registered", f.ID)
	}
	finding := f
	s.findings[f.ID] = &finding
	return nil
}

// Get returns a copy of the finding.
func (s *Store) Get(id string) (Finding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.findings[id]
	if !ok {
		return Finding{}, ErrFindingNotFound
	}
	return *f, nil
}

// History returns a copy of the finding's migration history, oldest first.
func (s *Store) History(id string) ([]TransitionRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.findings[id]; !ok {
		return nil, ErrFindingNotFound
	}
	return append([]TransitionRecord(nil), s.histories[id]...), nil
}

// Len returns the number of registered findings.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.findings)
}

// transition atomically validates the current state of the finding via
// `validate`, applies the new state and appends the audit record. If
// validate returns an error, nothing is changed and nothing is recorded.
func (s *Store) transition(rec TransitionRecord, validate func(cur Finding) error) (Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[rec.FindingID]
	if !ok {
		return Finding{}, ErrFindingNotFound
	}
	if err := validate(*f); err != nil {
		return Finding{}, err
	}
	rec.From = f.State
	f.State = rec.To
	f.UpdatedAt = rec.At
	s.histories[rec.FindingID] = append(s.histories[rec.FindingID], rec)
	return *f, nil
}

// migrateExpired moves every active finding whose deadline has been reached
// to StateOverdue in a single locked pass, appending one audit record per
// migrated finding. It returns the number of migrated findings.
func (s *Store) migrateExpired(now time.Time, actor, reason string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var migrated int
	for id, f := range s.findings {
		if !f.State.IsActive() || !f.Expired(now) {
			continue
		}
		s.histories[id] = append(s.histories[id], TransitionRecord{
			FindingID: id,
			From:      f.State,
			To:        StateOverdue,
			At:        now,
			Actor:     actor,
			Reason:    reason,
		})
		f.State = StateOverdue
		f.UpdatedAt = now
		migrated++
	}
	return migrated
}

// updateDeadline sets a new deadline for the finding. If the finding is
// still active and the new deadline has already been reached, it is migrated
// to StateOverdue in the same locked section and an audit record is appended.
func (s *Store) updateDeadline(id string, deadline, now time.Time, actor, reason string) (Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[id]
	if !ok {
		return Finding{}, ErrFindingNotFound
	}
	f.Deadline = deadline
	if f.State.IsActive() && f.Expired(now) {
		s.histories[id] = append(s.histories[id], TransitionRecord{
			FindingID: id,
			From:      f.State,
			To:        StateOverdue,
			At:        now,
			Actor:     actor,
			Reason:    reason,
		})
		f.State = StateOverdue
	}
	f.UpdatedAt = now
	return *f, nil
}
