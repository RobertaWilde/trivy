package resilientscan

import (
	"testing"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	trivyTypes "github.com/aquasecurity/trivy/pkg/types"
)

func TestGateFailClosed(t *testing.T) {
	tests := []struct {
		name       string
		result     Result
		policy     GatePolicy
		allowed    bool
		incomplete bool
	}{
		{
			name:    "complete clean scan",
			result:  Result{Complete: true},
			allowed: true,
		},
		{
			name: "incomplete scan with no findings",
			result: Result{
				Complete: false,
				Pending:  []string{"unit-2"},
			},
			allowed:    false,
			incomplete: true,
		},
		{
			name: "interrupted scan",
			result: Result{
				Interrupted: true,
				Complete:    false,
			},
			allowed:    false,
			incomplete: true,
		},
		{
			name: "complete with high finding",
			result: Result{
				Complete: true,
				Findings: []Finding{{ID: "CVE-1", Severity: SeverityHigh}},
			},
			allowed: false,
		},
		{
			name: "complete with medium finding",
			result: Result{
				Complete: true,
				Findings: []Finding{{ID: "CVE-2", Severity: SeverityMedium}},
			},
			policy:  GatePolicy{BlockAt: SeverityHigh},
			allowed: true,
		},
		{
			name: "critical threshold ignores high",
			result: Result{
				Complete: true,
				Findings: []Finding{{ID: "CVE-3", Severity: SeverityHigh}},
			},
			policy:  GatePolicy{BlockAt: SeverityCritical},
			allowed: true,
		},
		{
			name: "unknown severity fails closed",
			result: Result{
				Complete: true,
				Findings: []Finding{{ID: "CVE-4", Severity: SeverityUnknown}},
			},
			allowed: false,
		},
		{
			name: "unknown severity explicitly allowed",
			result: Result{
				Complete: true,
				Findings: []Finding{{ID: "CVE-4", Severity: SeverityUnknown}},
			},
			policy:  GatePolicy{BlockAt: SeverityHigh, AllowUnknown: true},
			allowed: true,
		},
		{
			name: "incomplete allowed only for diagnostics",
			result: Result{
				Complete: false,
				Pending:  []string{"unit-1"},
			},
			policy:  GatePolicy{BlockAt: SeverityHigh, AllowIncomplete: true},
			allowed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := Evaluate(tt.result, tt.policy)
			assert.Equal(t, tt.allowed, decision.Allowed, decision.Reason)
			assert.Equal(t, tt.incomplete, decision.Incomplete, decision.Reason)
		})
	}
}

func TestGateBlocksAllHighFindings(t *testing.T) {
	result := Result{
		Complete: true,
		Findings: []Finding{
			{ID: "CVE-HIGH", Severity: SeverityHigh},
			{ID: "CVE-CRIT", Severity: SeverityCritical},
			{ID: "CVE-LOW", Severity: SeverityLow},
		},
	}
	decision := Evaluate(result, DefaultGatePolicy())
	require.False(t, decision.Allowed)
	assert.Len(t, decision.Blocking, 2)
	assert.Error(t, Gate(result, DefaultGatePolicy()))
}

func TestEvaluateReportAdapter(t *testing.T) {
	report := trivyTypes.Report{
		Results: trivyTypes.Results{
			{
				Target: "alpine:3.20 (alpine)",
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-2026-0001",
						PkgName:          "openssl",
						InstalledVersion: "3.0.0",
						FixedVersion:     "3.0.1",
						Vulnerability: dbTypes.Vulnerability{
							Severity: "HIGH",
							Title:    "openssl issue",
						},
					},
					{
						VulnerabilityID: "CVE-2026-0002",
						PkgName:         "zlib",
						Vulnerability: dbTypes.Vulnerability{
							Severity: "LOW",
						},
					},
				},
			},
		},
	}

	findings := FindingsFromReport(report)
	require.Len(t, findings, 2)

	assert.False(t, EvaluateReport(report, true, DefaultGatePolicy()).Allowed)
	assert.False(t, EvaluateReport(report, false, DefaultGatePolicy()).Allowed)
}
