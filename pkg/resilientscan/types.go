// Package resilientscan provides a checkpointed, retryable scanner for
// vulnerability scans.
//
// Trivy's normal scan path returns either a complete report or an error. A
// caller that ignores a partial report (for example a CI gate that only looks
// at the findings that happened to be collected before a cancellation) can
// therefore allow an image with high-severity vulnerabilities. This package
// makes completeness explicit: every unit of work is checkpointed, interrupted
// runs can be resumed, retries are bounded and observable, and the gate fails
// closed unless every unit completed.
package resilientscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// StateVersion is the on-disk checkpoint format version.
const StateVersion = 1

// DefaultLatencySLO is the P99 scan budget required by the acceptance
// criteria.
const DefaultLatencySLO = 3 * time.Second

// Severity is the normalized severity of a vulnerability finding.
type Severity string

const (
	SeverityUnknown  Severity = "UNKNOWN"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// ParseSeverity normalizes the severities emitted by Trivy.
func ParseSeverity(value string) Severity {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MEDIUM":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

// Rank returns the ordering used by the gate. Unknown is deliberately below
// every known severity; the gate has a separate fail-closed switch for it.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// AtLeast reports whether s is at or above min.
func (s Severity) AtLeast(min Severity) bool {
	return s.Rank() >= min.Rank()
}

// Unit is one independently retryable and checkpointable piece of a scan,
// such as one image layer, one package group, or one scan target.
type Unit struct {
	ID      string `json:"id"`
	Target  string `json:"target,omitempty"`
	Version string `json:"version,omitempty"`
}

// Finding is the minimal vulnerability record needed for completeness and
// severity gating. It is intentionally independent of Trivy's report types so
// the engine can be used by client, server, and CI integrations alike.
type Finding struct {
	ID               string   `json:"id"`
	PkgName          string   `json:"pkg_name,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	PkgPath          string   `json:"pkg_path,omitempty"`
	Target           string   `json:"target,omitempty"`
	Severity         Severity `json:"severity"`
	Title            string   `json:"title,omitempty"`
	PrimaryURL       string   `json:"primary_url,omitempty"`
}

// Key is the stable deduplication key. Retries and resumed units can produce
// the same finding more than once; the result must still contain it once and
// must never drop it.
func (f Finding) Key() string {
	parts := []string{
		f.ID,
		f.PkgName,
		f.InstalledVersion,
		f.PkgPath,
		f.Target,
	}
	return strings.Join(parts, "\x00")
}

// UnitStatus is the durable state of one unit.
type UnitStatus string

const (
	UnitPending   UnitStatus = "pending"
	UnitCompleted UnitStatus = "completed"
	UnitFailed    UnitStatus = "failed"
)

// UnitState is the checkpointed state of one unit.
type UnitState struct {
	Unit      Unit       `json:"unit"`
	Status    UnitStatus `json:"status"`
	Findings  []Finding  `json:"findings,omitempty"`
	Attempts  int        `json:"attempts,omitempty"`
	Retryable bool       `json:"retryable,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	UpdatedAt time.Time  `json:"updated_at,omitempty"`
}

// State is the complete persistent checkpoint for a run.
type State struct {
	Version     int                  `json:"version"`
	RunID       string               `json:"run_id"`
	Fingerprint string               `json:"fingerprint"`
	Order       []string             `json:"order"`
	Units       map[string]UnitState `json:"units"`
	Complete    bool                 `json:"complete"`
	CreatedAt   time.Time            `json:"created_at"`
	UpdatedAt   time.Time            `json:"updated_at"`
}

// NewState creates a pending checkpoint for the given run.
func NewState(runID, fingerprint string, units []Unit, now time.Time) *State {
	state := &State{
		Version:     StateVersion,
		RunID:       runID,
		Fingerprint: fingerprint,
		Order:       make([]string, 0, len(units)),
		Units:       make(map[string]UnitState, len(units)),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	for _, unit := range units {
		state.Order = append(state.Order, unit.ID)
		state.Units[unit.ID] = UnitState{
			Unit:      unit,
			Status:    UnitPending,
			UpdatedAt: now,
		}
	}
	return state
}

// Clone returns a deep copy that can be persisted without exposing the
// engine's live state to a Store implementation.
func (s *State) Clone() *State {
	if s == nil {
		return nil
	}
	clone := &State{
		Version:     s.Version,
		RunID:       s.RunID,
		Fingerprint: s.Fingerprint,
		Order:       append([]string(nil), s.Order...),
		Units:       make(map[string]UnitState, len(s.Units)),
		Complete:    s.Complete,
		CreatedAt:   s.CreatedAt,
		UpdatedAt:   s.UpdatedAt,
	}
	for id, unit := range s.Units {
		unit.Findings = append([]Finding(nil), unit.Findings...)
		clone.Units[id] = unit
	}
	return clone
}

// RefreshComplete recomputes the completion flag from the unit states.
func (s *State) RefreshComplete(now time.Time) bool {
	complete := true
	for _, id := range s.Order {
		unit, ok := s.Units[id]
		if !ok || unit.Status != UnitCompleted {
			complete = false
			break
		}
	}
	s.Complete = complete
	s.UpdatedAt = now
	return complete
}

// Unfinished returns the units that still need work, in the original order.
func (s *State) Unfinished() []Unit {
	units := make([]Unit, 0, len(s.Order))
	for _, id := range s.Order {
		unit, ok := s.Units[id]
		if !ok || unit.Status != UnitCompleted {
			units = append(units, unit.Unit)
		}
	}
	return units
}

// Failure describes a unit that exhausted its retry budget.
type Failure struct {
	UnitID    string `json:"unit_id"`
	Attempts  int    `json:"attempts"`
	Retryable bool   `json:"retryable"`
	Error     string `json:"error"`
}

// Result is returned even when the run is incomplete or interrupted, so
// callers can report what was collected. Callers must use Complete (or the
// gate) and must not treat an incomplete Result as a clean scan.
type Result struct {
	RunID       string         `json:"run_id"`
	Findings    []Finding      `json:"findings,omitempty"`
	Completed   []string       `json:"completed,omitempty"`
	Pending     []string       `json:"pending,omitempty"`
	Failed      []Failure      `json:"failed,omitempty"`
	Attempts    map[string]int `json:"attempts,omitempty"`
	Interrupted bool           `json:"interrupted,omitempty"`
	Complete    bool           `json:"complete"`
	Duration    time.Duration  `json:"duration,omitempty"`
	// Latency is the recorder snapshot for scan attempts, not necessarily
	// this run alone when the recorder is shared.
	Latency LatencyStats `json:"latency,omitempty"`
}

// HighFindings returns findings at or above min.
func (r Result) HighFindings(min Severity) []Finding {
	var findings []Finding
	for _, finding := range r.Findings {
		if finding.Severity.AtLeast(min) {
			findings = append(findings, finding)
		}
	}
	return findings
}

// Spec identifies the work and the scanner semantics encoded by a checkpoint.
// Signature should change whenever the scanner logic changes in a way that can
// affect findings (rules, database version, flags, ...).
type Spec struct {
	Signature string `json:"signature,omitempty"`
	Units     []Unit `json:"units"`
}

// Request is the input of Scanner.Run.
type Request struct {
	RunID     string
	Signature string
	Units     []Unit
}

// ScanFunc scans one unit. It must honor ctx and should return all findings
// from that unit; partial findings accompanied by an error are discarded so a
// retry cannot silently inherit an incomplete unit result.
type ScanFunc func(ctx context.Context, unit Unit) ([]Finding, error)

var (
	// ErrNotFound is returned by a Store when a run has no checkpoint.
	ErrNotFound = errors.New("resilientscan: checkpoint not found")
	// ErrSpecMismatch means an existing checkpoint belongs to different work
	// or a different scanner version. Reusing it could hide findings.
	ErrSpecMismatch = errors.New("resilientscan: checkpoint belongs to a different scan specification")
	// ErrIncomplete means at least one unit failed or is still pending.
	ErrIncomplete = errors.New("resilientscan: scan incomplete")
	// ErrInvalidRunID means the run ID cannot be used as a checkpoint key.
	ErrInvalidRunID = errors.New("resilientscan: invalid run ID")
	// ErrInvalidUnit means a unit ID is empty or duplicated.
	ErrInvalidUnit = errors.New("resilientscan: invalid scan unit")
	// ErrInvalidConfig means the scanner configuration is unusable.
	ErrInvalidConfig = errors.New("resilientscan: invalid configuration")
)

// IncompleteError carries the failed and pending units alongside ErrIncomplete.
type IncompleteError struct {
	Pending  []string  `json:"pending,omitempty"`
	Failures []Failure `json:"failures,omitempty"`
}

func (e *IncompleteError) Error() string {
	if len(e.Failures) == 0 && len(e.Pending) == 0 {
		return ErrIncomplete.Error()
	}
	return fmt.Sprintf("%s: %d failed, %d pending", ErrIncomplete, len(e.Failures), len(e.Pending))
}

// Unwrap lets callers use errors.Is(err, ErrIncomplete).
func (e *IncompleteError) Unwrap() error {
	return ErrIncomplete
}

type permanentError struct {
	err error
}

func (e *permanentError) Error() string {
	return e.err.Error()
}

func (e *permanentError) Unwrap() error {
	return e.err
}

// Permanent marks an error as non-retryable (for example malformed input).
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err: err}
}

// IsPermanent reports whether err was marked with Permanent.
func IsPermanent(err error) bool {
	var target *permanentError
	return errors.As(err, &target)
}

// NormalizeUnits validates units and returns a defensive copy in input order.
func NormalizeUnits(units []Unit) ([]Unit, error) {
	normalized := make([]Unit, 0, len(units))
	seen := make(map[string]struct{}, len(units))
	for _, unit := range units {
		unit.ID = strings.TrimSpace(unit.ID)
		if unit.ID == "" {
			return nil, fmt.Errorf("%w: empty unit ID", ErrInvalidUnit)
		}
		if _, ok := seen[unit.ID]; ok {
			return nil, fmt.Errorf("%w: duplicate unit ID %q", ErrInvalidUnit, unit.ID)
		}
		seen[unit.ID] = struct{}{}
		normalized = append(normalized, unit)
	}
	return normalized, nil
}

// Fingerprint returns the deterministic checkpoint identity for a spec.
func Fingerprint(signature string, units []Unit) (string, error) {
	normalized, err := NormalizeUnits(units)
	if err != nil {
		return "", err
	}
	sorted := append([]Unit(nil), normalized...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})
	payload := struct {
		Version   int    `json:"version"`
		Signature string `json:"signature"`
		Units     []Unit `json:"units"`
	}{
		Version:   StateVersion,
		Signature: signature,
		Units:     sorted,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal scan fingerprint: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// MergeFindings deduplicates findings by Key. When two records describe the
// same finding, the higher severity wins and missing descriptive fields are
// filled from the other record. The output is deterministically sorted with
// high severities first, then by key.
func MergeFindings(findings []Finding) []Finding {
	merged := make(map[string]Finding, len(findings))
	for _, finding := range findings {
		finding.Severity = ParseSeverity(string(finding.Severity))
		key := finding.Key()
		old, ok := merged[key]
		if !ok {
			merged[key] = finding
			continue
		}
		merged[key] = mergeFinding(old, finding)
	}
	out := make([]Finding, 0, len(merged))
	for _, finding := range merged {
		out = append(out, finding)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity.Rank() != out[j].Severity.Rank() {
			return out[i].Severity.Rank() > out[j].Severity.Rank()
		}
		return out[i].Key() < out[j].Key()
	})
	return out
}

func mergeFinding(old, finding Finding) Finding {
	switch {
	case finding.Severity.Rank() > old.Severity.Rank():
		old = finding
	case finding.Severity.Rank() < old.Severity.Rank():
		return old
	default:
		if old.Title == "" {
			old.Title = finding.Title
		}
		if old.PrimaryURL == "" {
			old.PrimaryURL = finding.PrimaryURL
		}
		if old.FixedVersion == "" {
			old.FixedVersion = finding.FixedVersion
		}
	}
	return old
}
