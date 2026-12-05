package sla

import (
	"context"
	"time"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/clock"
)

// ActorSystem is the actor recorded for automatic expiry migrations.
const ActorSystem = "system"

// ErrIllegalTransition is returned when a requested migration is not
// declared in the state machine graph (e.g. a rollback request).
var ErrIllegalTransition = xerrors.New("illegal state transition")

// Engine drives the patch-deadline state machine on top of a Store.
type Engine struct {
	store *Store
}

// NewEngine returns an Engine backed by a fresh in-memory Store.
func NewEngine() *Engine {
	return &Engine{store: NewStore()}
}

// Store exposes the underlying tables for read queries.
func (e *Engine) Store() *Store {
	return e.store
}

// Register adds a new finding in StatePending.
func (e *Engine) Register(ctx context.Context, f Finding) error {
	if f.State == "" {
		f.State = StatePending
	}
	f.UpdatedAt = clock.Now(ctx)
	return e.store.Register(f)
}

// Transition migrates a finding to the requested state. The migration is
// applied only if it is declared in the state machine graph; anything else
// (rollbacks, self-transitions, moves out of closed) is rejected with
// ErrIllegalTransition and leaves no audit record.
func (e *Engine) Transition(ctx context.Context, id string, to State, actor, reason string) (Finding, error) {
	rec := TransitionRecord{
		FindingID: id,
		To:        to,
		At:        clock.Now(ctx),
		Actor:     actor,
		Reason:    reason,
	}
	return e.store.transition(rec, func(cur Finding) error {
		if !CanTransition(cur.State, to) {
			return xerrors.Errorf("%w: %s -> %s", ErrIllegalTransition, cur.State, to)
		}
		return nil
	})
}

// MigrateExpired migrates every active finding whose deadline has been
// reached to StateOverdue, appending one audit record per finding.
// A deadline exactly equal to now counts as expired.
// It returns the number of migrated findings.
func (e *Engine) MigrateExpired(ctx context.Context) (int, error) {
	return e.store.migrateExpired(clock.Now(ctx), ActorSystem, "deadline expired"), nil
}

// UpdateDeadline changes the remediation deadline of a finding. If the new
// deadline has already been reached (e.g. the deadline was shortened into
// the past) and the finding is still active, it is migrated to StateOverdue
// immediately and the migration is audited. State never moves backwards:
// extending the deadline of an overdue finding leaves it overdue.
func (e *Engine) UpdateDeadline(ctx context.Context, id string, deadline time.Time, actor, reason string) (Finding, error) {
	return e.store.updateDeadline(id, deadline, clock.Now(ctx), actor, reason)
}

// Get returns the current finding row (deadline + current state).
func (e *Engine) Get(id string) (Finding, error) {
	return e.store.Get(id)
}

// History returns the audited migration history of a finding, oldest first.
func (e *Engine) History(id string) ([]TransitionRecord, error) {
	return e.store.History(id)
}
