package sla

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCanTransition(t *testing.T) {
	tests := []struct {
		name string
		from State
		to   State
		want bool
	}{
		{name: "pending to in_progress", from: StatePending, to: StateInProgress, want: true},
		{name: "pending to overdue (expiry)", from: StatePending, to: StateOverdue, want: true},
		{name: "pending to closed", from: StatePending, to: StateClosed, want: true},
		{name: "in_progress to overdue (expiry)", from: StateInProgress, to: StateOverdue, want: true},
		{name: "in_progress to closed", from: StateInProgress, to: StateClosed, want: true},
		{name: "overdue to closed", from: StateOverdue, to: StateClosed, want: true},
		// Rollbacks and anything not declared are forbidden.
		{name: "rollback overdue to in_progress", from: StateOverdue, to: StateInProgress, want: false},
		{name: "rollback overdue to pending", from: StateOverdue, to: StatePending, want: false},
		{name: "rollback in_progress to pending", from: StateInProgress, to: StatePending, want: false},
		{name: "rollback closed to in_progress", from: StateClosed, to: StateInProgress, want: false},
		{name: "closed to overdue", from: StateClosed, to: StateOverdue, want: false},
		{name: "self transition pending", from: StatePending, to: StatePending, want: false},
		{name: "self transition overdue", from: StateOverdue, to: StateOverdue, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, CanTransition(tt.from, tt.to))
		})
	}
}
