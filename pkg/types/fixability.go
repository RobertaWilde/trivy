package types

// Fixability statuses reported for a detected vulnerability. They mirror the
// internal statuses of pkg/fixability and are duplicated here so that report
// DTOs stay independent of the derivation engine.
const (
	FixabilityFixable       = "fixable"
	FixabilityUnfixable     = "unfixable"
	FixabilityNoFix         = "no_fix"
	FixabilityContradiction = "contradiction"
	FixabilityUnknown       = "unknown"
)

// Fixability is the report-facing result of deriving whether the advisory's
// fixed versions are reachable under the project's lock/manifest constraints.
type Fixability struct {
	// Status is one of the Fixability* constants.
	Status string `json:",omitempty"`
	// Reason is a machine-readable explanation of the status.
	Reason string `json:",omitempty"`
	// Message is a human-readable explanation.
	Message string `json:",omitempty"`
	// FeasibleVersions lists candidate fixed versions that satisfy every
	// constraint. Empty when no candidate is reachable.
	FeasibleVersions []string `json:",omitempty"`
	// RejectedVersions lists candidate fixed versions that violate at least one
	// constraint, with the raw violating constraint expressions.
	RejectedVersions []RejectedFix `json:",omitempty"`
}

// RejectedFix pairs a candidate fixed version with the constraints that
// prevented it from being selected.
type RejectedFix struct {
	Version             string   `json:",omitempty"`
	ViolatedConstraints []string `json:",omitempty"`
}
