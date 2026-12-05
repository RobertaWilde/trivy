package sla

import "time"

// Finding is a single tracked finding in the "finding-deadline-state" table.
type Finding struct {
	// ID uniquely identifies the finding (e.g. the vulnerability fingerprint).
	ID string

	// VulnerabilityID is the upstream advisory ID, e.g. CVE-2024-1234.
	VulnerabilityID string

	// PkgName is the affected package name.
	PkgName string

	// Severity is the finding severity (CRITICAL, HIGH, ...), kept for reporting.
	Severity string

	// Deadline is the remediation due time. A finding is considered expired
	// when the current time is equal to or later than the deadline.
	Deadline time.Time

	// State is the current lifecycle state.
	State State

	// UpdatedAt is the time of the last state migration or registration.
	UpdatedAt time.Time
}

// Expired reports whether the finding's deadline has been reached at `now`.
// A deadline exactly equal to `now` counts as expired.
func (f Finding) Expired(now time.Time) bool {
	return !f.Deadline.After(now)
}

// TransitionRecord is one entry of the append-only migration-history table.
type TransitionRecord struct {
	FindingID string
	From      State
	To        State
	At        time.Time
	// Actor is who triggered the migration ("system" for expiry migration).
	Actor string
	// Reason is a human-readable justification, e.g. "deadline expired".
	Reason string
}
