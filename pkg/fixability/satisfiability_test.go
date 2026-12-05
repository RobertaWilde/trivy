package fixability

import (
	"testing"

	"github.com/stretchr/testify/assert"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestEngine_ContradictionVariants(t *testing.T) {
	tests := []struct {
		name       string
		ecosystem  ftypes.LangType
		constraint []string
		want       Status
	}{
		{
			name:       "two distinct pins",
			ecosystem:  ftypes.Npm,
			constraint: []string{"1.0.0", "2.0.0"},
			want:       StatusContradiction,
		},
		{
			name:       "pin outside range",
			ecosystem:  ftypes.Npm,
			constraint: []string{"3.0.0", "<2.0.0"},
			want:       StatusContradiction,
		},
		{
			name:       "lower exceeds upper inclusive",
			ecosystem:  ftypes.Cargo,
			constraint: []string{">=3.0.0", "<=2.0.0"},
			want:       StatusContradiction,
		},
		{
			name:       "matching inclusive bounds are satisfiable",
			ecosystem:  ftypes.Npm,
			constraint: []string{">=2.0.0", "<=2.0.0"},
			want:       StatusFixable,
		},
		{
			name:       "overlapping range is satisfiable",
			ecosystem:  ftypes.Pip,
			constraint: []string{">=1.0", "<2.0"},
			want:       StatusFixable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := make([]Constraint, 0, len(tt.constraint))
			for _, raw := range tt.constraint {
				cs = append(cs, Constraint{Raw: raw})
			}
			candidate := "2.0.0"
			if tt.name == "overlapping range is satisfiable" {
				candidate = "1.5.0"
			}
			engine := NewEngine()
			got := engine.Derive(Finding{
				VulnerabilityID:        "CVE",
				Ecosystem:              tt.ecosystem,
				PkgName:                "pkg",
				InstalledVersion:       "1.0.0",
				CandidateFixedVersions: []string{candidate},
				Constraints:            cs,
			})
			assert.Equal(t, tt.want, got.Status, got.Message)
		})
	}
}

func TestCompareNumeric(t *testing.T) {
	assert.Equal(t, -1, compareNumeric("1.2.3", "1.2.4"))
	assert.Equal(t, 0, compareNumeric("1.2", "1.2.0"))
	assert.Equal(t, 1, compareNumeric("2.0.0-rc1", "1.9.9"))
	assert.Equal(t, 0, compareNumeric("1.2.3+build", "1.2.3"))
}
