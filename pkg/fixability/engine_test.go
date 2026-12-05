package fixability

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func cons(raw string) Constraint {
	return Constraint{Source: "package.json", Raw: raw}
}

func TestEngine_Derive(t *testing.T) {
	tests := []struct {
		name           string
		finding        Finding
		wantStatus     Status
		wantReason     Reason
		wantFeasible   []string
		wantRejected   int
		wantParseError bool
	}{
		{
			name: "fixable single candidate inside range",
			finding: Finding{
				VulnerabilityID:        "CVE-1",
				Ecosystem:              ftypes.Npm,
				PkgName:                "lodash",
				InstalledVersion:       "4.17.20",
				CandidateFixedVersions: []string{"4.17.21"},
				Constraints:            []Constraint{cons("^4.17.0")},
			},
			wantStatus:   StatusFixable,
			wantReason:   ReasonCandidateSatisfied,
			wantFeasible: []string{"4.17.21"},
		},
		{
			name: "fixed version outside upgradable range is unfixable",
			finding: Finding{
				VulnerabilityID:        "CVE-2",
				Ecosystem:              ftypes.Npm,
				PkgName:                "left-pad",
				InstalledVersion:       "1.3.0",
				CandidateFixedVersions: []string{"2.0.0"},
				Constraints:            []Constraint{cons("^1.0.0")},
			},
			wantStatus:   StatusUnfixable,
			wantReason:   ReasonCandidateOutOfRange,
			wantRejected: 1,
		},
		{
			name: "multiple candidates with only one feasible",
			finding: Finding{
				VulnerabilityID:        "CVE-3",
				Ecosystem:              ftypes.Npm,
				PkgName:                "debug",
				InstalledVersion:       "3.2.6",
				CandidateFixedVersions: []string{"3.2.7", "4.0.0"},
				Constraints:            []Constraint{cons("^3.2.0")},
			},
			wantStatus:   StatusFixable,
			wantReason:   ReasonCandidateSatisfied,
			wantFeasible: []string{"3.2.7"},
			wantRejected: 1,
		},
		{
			name: "no fixed version",
			finding: Finding{
				VulnerabilityID:  "CVE-4",
				Ecosystem:        ftypes.Npm,
				PkgName:          "vuln-lib",
				InstalledVersion: "1.0.0",
				Constraints:      []Constraint{cons("^1.0.0")},
			},
			wantStatus: StatusNoFix,
			wantReason: ReasonNoFixedVersion,
		},
		{
			name: "contradictory constraints exclude every version",
			finding: Finding{
				VulnerabilityID:        "CVE-5",
				Ecosystem:              ftypes.Npm,
				PkgName:                "chaos",
				InstalledVersion:       "1.5.0",
				CandidateFixedVersions: []string{"1.6.0", "2.0.0"},
				Constraints: []Constraint{
					cons(">=2.0.0"),
					cons("<2.0.0"),
				},
			},
			wantStatus: StatusContradiction,
			wantReason: ReasonContradictory,
		},
		{
			name: "malformed constraint is contradiction",
			finding: Finding{
				VulnerabilityID:        "CVE-6",
				Ecosystem:              ftypes.Cargo,
				PkgName:                "serde",
				InstalledVersion:       "1.0.0",
				CandidateFixedVersions: []string{"1.0.1"},
				Constraints:            []Constraint{cons(">>>>not-a-constraint")},
			},
			wantStatus: StatusContradiction,
			wantReason: ReasonContradictory,
		},
		{
			name: "no constraints yields unknown",
			finding: Finding{
				VulnerabilityID:        "CVE-7",
				Ecosystem:              ftypes.Npm,
				PkgName:                "orphan",
				InstalledVersion:       "1.0.0",
				CandidateFixedVersions: []string{"1.1.0"},
			},
			wantStatus: StatusUnknown,
			wantReason: ReasonNoConstraints,
		},
		{
			name: "unparseable candidate version",
			finding: Finding{
				VulnerabilityID:        "CVE-8",
				Ecosystem:              ftypes.Cargo,
				PkgName:                "semver-ish",
				InstalledVersion:       "1.0.0",
				CandidateFixedVersions: []string{"not-a-version"},
				Constraints:            []Constraint{cons("^1.0.0")},
			},
			wantStatus:     StatusUnknown,
			wantReason:     ReasonUnparseableCandidate,
			wantParseError: true,
		},
		{
			name: "all candidates outside range with python pep440",
			finding: Finding{
				VulnerabilityID:        "CVE-9",
				Ecosystem:              ftypes.Pip,
				PkgName:                "requests",
				InstalledVersion:       "2.31.0",
				CandidateFixedVersions: []string{"3.0.0"},
				Constraints:            []Constraint{cons(">=2.0,<3.0")},
			},
			wantStatus:   StatusUnfixable,
			wantReason:   ReasonCandidateOutOfRange,
			wantRejected: 1,
		},
		{
			name: "ruby gem pessimistic constraint",
			finding: Finding{
				VulnerabilityID:        "CVE-10",
				Ecosystem:              ftypes.Bundler,
				PkgName:                "rails",
				InstalledVersion:       "7.0.4",
				CandidateFixedVersions: []string{"7.0.5", "7.1.0"},
				Constraints:            []Constraint{cons("~> 7.0.0")},
			},
			wantStatus:   StatusFixable,
			wantFeasible: []string{"7.0.5"},
			wantRejected: 1,
		},
		{
			name: "duplicate constraints are de-duplicated",
			finding: Finding{
				VulnerabilityID:        "CVE-11",
				Ecosystem:              ftypes.Npm,
				PkgName:                "dup",
				InstalledVersion:       "1.0.0",
				CandidateFixedVersions: []string{"1.0.1"},
				Constraints:            []Constraint{cons("^1.0.0"), cons("^1.0.0")},
			},
			wantStatus:   StatusFixable,
			wantFeasible: []string{"1.0.1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := NewEngine()
			got := engine.Derive(tt.finding)

			assert.Equal(t, tt.wantStatus, got.Status)
			wantReason := tt.wantReason
			if wantReason == "" {
				wantReason = ReasonCandidateSatisfied
			}
			assert.Equal(t, wantReason, got.Reason)
			assert.Equal(t, tt.wantFeasible, got.FeasibleVersions)
			assert.NotEmpty(t, got.Message)

			rejected := 0
			for _, c := range got.Candidates {
				if len(c.ViolatedConstraints) > 0 {
					rejected++
				}
				if tt.wantParseError {
					assert.NotEmpty(t, c.ParseError)
				}
			}
			assert.Equal(t, tt.wantRejected, rejected)
		})
	}
}

func TestEngine_DeriveMany_Performance(t *testing.T) {
	// Performance gate: deriving 10k findings must finish within 2s. The cache
	// makes repeated identical constraints O(1) after the first parse.
	const n = 10_000
	engine := NewEngine()
	findings := make([]Finding, n)
	for i := range findings {
		findings[i] = Finding{
			VulnerabilityID:        "CVE-PERF",
			Ecosystem:              ftypes.Npm,
			PkgName:                "left-pad",
			InstalledVersion:       "1.3.0",
			CandidateFixedVersions: []string{"2.0.0", "2.1.0"},
			Constraints:            []Constraint{cons("^1.0.0")},
		}
	}

	start := time.Now()
	results := engine.DeriveMany(findings)
	elapsed := time.Since(start)

	require.Len(t, results, n)
	for _, r := range results {
		assert.Equal(t, StatusUnfixable, r.Status)
	}
	assert.Less(t, elapsed, 2*time.Second, "deriving %d findings took %s", n, elapsed)
	t.Logf("derived %d findings in %s (%.1f findings/ms)", n, elapsed, float64(n)/float64(elapsed.Milliseconds()))
}

func TestNewFinding_SplitsFixedVersions(t *testing.T) {
	f := NewFinding("CVE-X", ftypes.Npm, "pkg", "1.0.0", "1.0.1, 2.0.0 ,", nil)
	assert.Equal(t, []string{"1.0.1", "2.0.0"}, f.CandidateFixedVersions)
}
