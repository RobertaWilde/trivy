// Package sla implements a patch-deadline (SLA) state machine for findings.
//
// Each finding carries a remediation deadline and moves through the declared
// state graph:
//
//	pending (待评估) -> in_progress (进行中) -> overdue (超期) -> closed (已关闭)
//
// Expiry migration (pending/in_progress -> overdue) is performed in batch by
// Engine.MigrateExpired, and every state migration is appended to an
// append-only audit log so the full migration history of a finding can be
// inspected later.
package sla

import "slices"

// State is the lifecycle state of a finding's patch-deadline tracking.
type State string

const (
	// StatePending means the finding has been discovered but not yet triaged (待评估).
	StatePending State = "pending"
	// StateInProgress means remediation work has started (进行中).
	StateInProgress State = "in_progress"
	// StateOverdue means the remediation deadline has passed (超期).
	StateOverdue State = "overdue"
	// StateClosed means the finding is resolved or dismissed (已关闭).
	StateClosed State = "closed"
)

// transitions is the declared state machine graph. A migration is allowed
// only if it appears here; everything else (including rollbacks such as
// overdue -> in_progress) is rejected.
var transitions = map[State][]State{
	StatePending:    {StateInProgress, StateOverdue, StateClosed},
	StateInProgress: {StateOverdue, StateClosed},
	StateOverdue:    {StateClosed},
	StateClosed:     {},
}

// CanTransition reports whether migrating from state `from` to state `to`
// is allowed by the declared graph.
func CanTransition(from, to State) bool {
	return slices.Contains(transitions[from], to)
}

// IsActive reports whether the finding is still subject to expiry migration,
// i.e. it has not been closed yet and is not already overdue.
func (s State) IsActive() bool {
	return s == StatePending || s == StateInProgress
}
