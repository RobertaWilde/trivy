package fixability

import (
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// Status describes whether a finding can actually be remediated given the
// version constraints recorded in the project's lock/manifest files.
type Status string

const (
	// StatusFixable means at least one candidate fixed version satisfies every
	// applicable constraint and is reachable from the installed version.
	StatusFixable Status = "fixable"

	// StatusUnfixable means candidate fixed versions exist, but none of them
	// satisfies the lock/manifest constraints (e.g. the fix is on a newer major
	// line while the manifest pins the current major).
	StatusUnfixable Status = "unfixable"

	// StatusNoFix means the advisory does not provide any fixed version.
	StatusNoFix Status = "no_fix"

	// StatusContradiction means the constraints themselves cannot be satisfied
	// together (or none of them can even be parsed for the ecosystem).
	StatusContradiction Status = "contradiction"

	// StatusUnknown means there is not enough information to derive feasibility
	// (e.g. no constraints were supplied for the affected package).
	StatusUnknown Status = "unknown"
)

// Reason gives a short, machine-readable explanation of the derived status.
type Reason string

const (
	ReasonCandidateSatisfied   Reason = "candidate_satisfies_constraints"
	ReasonCandidateOutOfRange  Reason = "fixed_version_outside_constraint_range"
	ReasonNoFixedVersion       Reason = "no_fixed_version"
	ReasonContradictory        Reason = "constraints_contradict_each_other"
	ReasonUnparseableCandidate Reason = "unparseable_fixed_version"
	ReasonNoConstraints        Reason = "no_constraints_available"
)

// Constraint is a single version requirement declared in a manifest or lock
// file (e.g. `^1.2.3` in package.json, `~> 2.5` in a Gemfile).
type Constraint struct {
	// Source identifies where the constraint came from, e.g. the manifest path.
	Source string
	// Raw is the original constraint expression as written by the user.
	Raw string
}

// Finding is the minimal input needed to derive the feasibility of fixing one
// detected vulnerability.
type Finding struct {
	// VulnerabilityID is the advisory identifier (CVE/GHSA/...), used for traces.
	VulnerabilityID string
	// Ecosystem is the Trivy language type (npm, pip, cargo, ...).
	Ecosystem ftypes.LangType
	// PkgName is the affected package name.
	PkgName string
	// InstalledVersion is the version currently resolved in the lock file.
	InstalledVersion string
	// CandidateFixedVersions are the fixed versions reported by the advisory.
	// Trivy stores them comma-separated in DetectedVulnerability.FixedVersion.
	CandidateFixedVersions []string
	// Constraints are the manifest/lock-file constraints that bound the versions
	// the package may be upgraded to. Multiple entries are intersected (AND).
	Constraints []Constraint
}

// CandidateEvaluation records the feasibility decision for one fixed version.
type CandidateEvaluation struct {
	// Version is the candidate fixed version.
	Version string
	// Feasible is true when the candidate satisfies every constraint and is not
	// older than the installed version.
	Feasible bool
	// ViolatedConstraints lists the constraints that rejected this candidate.
	ViolatedConstraints []Constraint
	// ParseError is set when the candidate version cannot be parsed.
	ParseError string
}

// Result is the feasibility derivation for a single finding.
type Result struct {
	VulnerabilityID string
	PkgName         string
	Status          Status
	Reason          Reason
	// Message is a human-readable explanation suitable for reports.
	Message string
	// InstalledVersion echoes the finding input.
	InstalledVersion string
	// Constraints echoes the normalized, de-duplicated constraints used.
	Constraints []Constraint
	// Candidates holds the per-candidate evaluation, in input order.
	Candidates []CandidateEvaluation
	// FeasibleVersions lists the candidate versions that can actually be
	// upgraded to under the current constraints.
	FeasibleVersions []string
}

// Row is one line of the "发现-候选修复版本-约束-可行性" table.
type Row struct {
	Finding        string
	CandidateFixes string
	Constraints    string
	Feasibility    Status
	FeasibleFixes  string
	Reason         Reason
	Message        string
}

// splitFixedVersions parses Trivy's comma-separated FixedVersion field.
func splitFixedVersions(fixedVersion string) []string {
	var out []string
	for _, part := range strings.Split(fixedVersion, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// NewFinding builds a Finding from the fields available on a detected
// vulnerability, splitting the comma-separated FixedVersion field.
func NewFinding(vulnerabilityID string, ecosystem ftypes.LangType, pkgName, installedVersion, fixedVersion string, constraints []Constraint) Finding {
	return Finding{
		VulnerabilityID:        vulnerabilityID,
		Ecosystem:              ecosystem,
		PkgName:                pkgName,
		InstalledVersion:       installedVersion,
		CandidateFixedVersions: splitFixedVersions(fixedVersion),
		Constraints:            constraints,
	}
}
