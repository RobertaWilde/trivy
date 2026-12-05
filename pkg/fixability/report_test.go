package fixability

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestAnalyzeReport_EndToEnd(t *testing.T) {
	report := &types.Report{
		Results: types.Results{
			{
				Target: "package-lock.json",
				Type:   ftypes.Npm,
				Class:  types.ClassLangPkg,
				Packages: []ftypes.Package{
					{
						Name:    "left-pad",
						Version: "1.3.0",
						Constraints: []ftypes.PackageConstraint{
							{Source: "package.json", Raw: "^1.0.0"},
						},
					},
				},
				Vulnerabilities: []types.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-OK",
						PkgName:          "left-pad",
						InstalledVersion: "1.3.0",
						FixedVersion:     "1.3.1",
					},
					{
						VulnerabilityID:  "CVE-MAJOR",
						PkgName:          "left-pad",
						InstalledVersion: "1.3.0",
						FixedVersion:     "2.0.0",
					},
					{
						VulnerabilityID:  "CVE-NOFIX",
						PkgName:          "left-pad",
						InstalledVersion: "1.3.0",
					},
				},
			},
		},
	}

	index := IndexFromReport(*report)
	results := AnalyzeReport(report, index)

	require.Len(t, results, 3)

	ok := report.Results[0].Vulnerabilities[0].Fixability
	require.NotNil(t, ok)
	assert.Equal(t, types.FixabilityFixable, ok.Status)
	assert.Equal(t, []string{"1.3.1"}, ok.FeasibleVersions)

	major := report.Results[0].Vulnerabilities[1].Fixability
	require.NotNil(t, major)
	assert.Equal(t, types.FixabilityUnfixable, major.Status)
	assert.Empty(t, major.FeasibleVersions)
	require.Len(t, major.RejectedVersions, 1)
	assert.Equal(t, "2.0.0", major.RejectedVersions[0].Version)
	assert.Contains(t, major.RejectedVersions[0].ViolatedConstraints, "^1.0.0")

	nofix := report.Results[0].Vulnerabilities[2].Fixability
	require.NotNil(t, nofix)
	assert.Equal(t, types.FixabilityNoFix, nofix.Status)
}

func TestAnalyzeReport_UnknownWithoutConstraints(t *testing.T) {
	report := &types.Report{
		Results: types.Results{
			{
				Type: ftypes.Npm,
				Vulnerabilities: []types.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-X",
						PkgName:          "mystery",
						InstalledVersion: "1.0.0",
						FixedVersion:     "1.1.0",
					},
				},
			},
		},
	}

	results := AnalyzeReport(report, ConstraintIndex{})
	require.Len(t, results, 1)
	assert.Equal(t, StatusUnknown, results[0].Status)
	assert.Equal(t, types.FixabilityUnknown, report.Results[0].Vulnerabilities[0].Fixability.Status)
}

func TestIndexFromApplications(t *testing.T) {
	apps := []ftypes.Application{
		{
			Type: ftypes.Cargo,
			Packages: []ftypes.Package{
				{
					Name: "serde",
					Constraints: []ftypes.PackageConstraint{
						{Source: "Cargo.toml", Raw: "1.0"},
					},
				},
			},
		},
	}

	index := IndexFromApplications(apps)
	got := index[ConstraintKey{Ecosystem: ftypes.Cargo, PkgName: "serde"}]
	require.Len(t, got, 1)
	assert.Equal(t, "1.0", got[0].Raw)
	assert.Equal(t, "Cargo.toml", got[0].Source)
}
