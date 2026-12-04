package merge

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestMerge_MisconfigurationsDedupByResourceAndRule(t *testing.T) {
	configReport := types.Report{
		ArtifactName: "my-project",
		ArtifactType: ftypes.TypeFilesystem,
		Results: types.Results{
			{
				Target: "Dockerfile",
				Class:  types.ClassConfig,
				Type:   ftypes.Dockerfile,
				Misconfigurations: []types.DetectedMisconfiguration{
					{
						ID:       "AVD-DS-0001",
						AVDID:    "AVD-DS-0001",
						Title:    "No HEALTHCHECK instruction",
						Severity: "MEDIUM",
						Status:   types.MisconfStatusFailure,
						CauseMetadata: ftypes.CauseMetadata{
							Resource:  "Dockerfile.",
							StartLine: 1,
							EndLine:   10,
						},
					},
					{
						ID:       "AVD-DS-0002",
						Title:    "No USER instruction",
						Severity: "HIGH",
						Status:   types.MisconfStatusFailure,
						CauseMetadata: ftypes.CauseMetadata{
							Resource:  "Dockerfile.",
							StartLine: 1,
							EndLine:   10,
						},
					},
				},
			},
		},
	}

	imageReport := types.Report{
		ArtifactName: "myapp:latest",
		ArtifactType: ftypes.TypeContainerImage,
		Results: types.Results{
			{
				Target: "./Dockerfile",
				Class:  types.ClassConfig,
				Type:   ftypes.Dockerfile,
				Misconfigurations: []types.DetectedMisconfiguration{
					{
						// Same issue as the config scan; only the layer evidence differs.
						ID:       "AVD-DS-0001",
						AVDID:    "AVD-DS-0001",
						Title:    "No HEALTHCHECK instruction",
						Severity: "MEDIUM",
						Status:   types.MisconfStatusFailure,
						Layer: ftypes.Layer{
							Digest: "sha256:layer-1",
						},
						CauseMetadata: ftypes.CauseMetadata{
							Resource:  "Dockerfile.",
							StartLine: 1,
							EndLine:   10,
						},
					},
					{
						// Issue only found in the image scan.
						ID:       "AVD-DS-0003",
						Title:    "Latest image tag used",
						Severity: "LOW",
						Status:   types.MisconfStatusFailure,
						CauseMetadata: ftypes.CauseMetadata{
							Resource:  "Dockerfile.",
							StartLine: 1,
							EndLine:   1,
						},
					},
				},
			},
		},
	}

	merged := Merge([]types.Report{configReport, imageReport})

	require.Len(t, merged.Results, 1, "normalized targets must be merged into one result")
	result := merged.Results[0]

	require.Len(t, result.Misconfigurations, 3, "the duplicate issue must be counted once")

	byID := make(map[string]types.DetectedMisconfiguration)
	for _, m := range result.Misconfigurations {
		byID[m.ID] = m
	}

	duplicate := byID["AVD-DS-0001"]
	assert.Len(t, duplicate.Sources, 2, "both scans must be attributed")
	assert.Equal(t, "my-project", duplicate.Sources[0].ArtifactName)
	assert.Equal(t, ftypes.TypeFilesystem, duplicate.Sources[0].ArtifactType)
	assert.Equal(t, "myapp:latest", duplicate.Sources[1].ArtifactName)
	assert.Equal(t, ftypes.TypeContainerImage, duplicate.Sources[1].ArtifactType)
	assert.Equal(t, "sha256:layer-1", duplicate.Layer.Digest, "image-side evidence must be retained")

	assert.Len(t, byID["AVD-DS-0002"].Sources, 1)
	assert.Len(t, byID["AVD-DS-0003"].Sources, 1)

	require.NotNil(t, result.MisconfSummary)
	assert.Equal(t, 3, result.MisconfSummary.Failures)
	assert.Equal(t, 0, result.MisconfSummary.Successes)

	// Header fields come from the first report.
	assert.Equal(t, "my-project", merged.ArtifactName)
	assert.Equal(t, ftypes.TypeFilesystem, merged.ArtifactType)
}

func TestMerge_DistinctInstancesAreNotCollapsed(t *testing.T) {
	base := types.Report{
		ArtifactName: "project",
		ArtifactType: ftypes.TypeFilesystem,
		Results: types.Results{
			{
				Target: "main.tf",
				Class:  types.ClassConfig,
				Type:   ftypes.Terraform,
				Misconfigurations: []types.DetectedMisconfiguration{
					{
						ID:     "AVD-AWS-0001",
						Status: types.MisconfStatusFailure,
						CauseMetadata: ftypes.CauseMetadata{
							Resource:  "aws_s3_bucket.a",
							StartLine: 5,
							EndLine:   9,
						},
					},
					{
						ID:     "AVD-AWS-0001",
						Status: types.MisconfStatusFailure,
						CauseMetadata: ftypes.CauseMetadata{
							Resource:  "aws_s3_bucket.b",
							StartLine: 12,
							EndLine:   18,
						},
					},
				},
			},
		},
	}

	merged := Merge([]types.Report{base})
	require.Len(t, merged.Results, 1)
	assert.Len(t, merged.Results[0].Misconfigurations, 2, "different resources must stay separate")
}

func TestMerge_VulnerabilitiesAndSecrets(t *testing.T) {
	first := types.Report{
		ArtifactName: "project",
		ArtifactType: ftypes.TypeFilesystem,
		Results: types.Results{
			{
				Target: "package-lock.json",
				Class:  types.ClassLangPkg,
				Vulnerabilities: []types.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-2024-0001",
						PkgID:            "lodash@4.17.20",
						PkgName:          "lodash",
						InstalledVersion: "4.17.20",
						FixedVersion:     "",
					},
				},
				Secrets: []types.DetectedSecret{
					{
						RuleID:    "aws-access-key-id",
						Match:     "AKIAIOSFODNN7EXAMPLE",
						StartLine: 3,
						EndLine:   3,
					},
				},
			},
		},
	}
	second := types.Report{
		ArtifactName: "myapp:latest",
		ArtifactType: ftypes.TypeContainerImage,
		Results: types.Results{
			{
				Target: "package-lock.json",
				Class:  types.ClassLangPkg,
				Vulnerabilities: []types.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-2024-0001",
						PkgID:            "lodash@4.17.20",
						PkgName:          "lodash",
						InstalledVersion: "4.17.20",
						FixedVersion:     "4.17.21",
					},
				},
				Secrets: []types.DetectedSecret{
					{
						RuleID:    "aws-access-key-id",
						Match:     "AKIAIOSFODNN7EXAMPLE",
						StartLine: 3,
						EndLine:   3,
					},
				},
			},
		},
	}

	merged := Merge([]types.Report{first, second})
	require.Len(t, merged.Results, 1)
	result := merged.Results[0]

	require.Len(t, result.Vulnerabilities, 1)
	vuln := result.Vulnerabilities[0]
	assert.Len(t, vuln.Sources, 2)
	assert.Equal(t, "4.17.21", vuln.FixedVersion, "missing evidence should be filled in")

	require.Len(t, result.Secrets, 1)
	assert.Len(t, result.Secrets[0].Sources, 2)
}

func TestMerge_Licenses(t *testing.T) {
	first := types.Report{
		ArtifactName: "project",
		ArtifactType: ftypes.TypeFilesystem,
		Results: types.Results{
			{
				Target: "package-lock.json",
				Class:  types.ClassLicense,
				Licenses: []types.DetectedLicense{
					{Name: "GPL-3.0", PkgName: "some-pkg", Severity: "HIGH"},
				},
			},
		},
	}
	second := types.Report{
		ArtifactName: "myapp:latest",
		ArtifactType: ftypes.TypeContainerImage,
		Results: types.Results{
			{
				Target: "package-lock.json",
				Class:  types.ClassLicense,
				Licenses: []types.DetectedLicense{
					{Name: "GPL-3.0", PkgName: "some-pkg", Severity: "HIGH"},
					{Name: "MIT", PkgName: "other-pkg", Severity: "LOW"},
				},
			},
		},
	}

	merged := Merge([]types.Report{first, second})
	require.Len(t, merged.Results, 1)
	require.Len(t, merged.Results[0].Licenses, 2)

	var gpl *types.DetectedLicense
	for i := range merged.Results[0].Licenses {
		if merged.Results[0].Licenses[i].Name == "GPL-3.0" {
			gpl = &merged.Results[0].Licenses[i]
		}
	}
	require.NotNil(t, gpl)
	assert.Len(t, gpl.Sources, 2)
}

func TestMerge_EmptyInput(t *testing.T) {
	assert.Equal(t, types.Report{}, Merge(nil))
}

func TestMerge_ThreeReportsAndWithinReportDedup(t *testing.T) {
	finding := func() types.DetectedMisconfiguration {
		return types.DetectedMisconfiguration{
			ID:       "AVD-DS-0001",
			Severity: "MEDIUM",
			Status:   types.MisconfStatusFailure,
			CauseMetadata: ftypes.CauseMetadata{
				Resource:  "Dockerfile.",
				StartLine: 1,
				EndLine:   10,
			},
		}
	}

	report := func(artifact string, artifactType ftypes.ArtifactType, repeated bool) types.Report {
		findings := []types.DetectedMisconfiguration{finding()}
		if repeated {
			// Simulate an already duplicated finding inside one input report.
			findings = append(findings, finding())
		}
		return types.Report{
			ArtifactName: artifact,
			ArtifactType: artifactType,
			Results: types.Results{
				{
					Target:            "Dockerfile",
					Class:             types.ClassConfig,
					Type:              ftypes.Dockerfile,
					Misconfigurations: findings,
				},
			},
		}
	}

	merged := Merge([]types.Report{
		report("config-scan", ftypes.TypeFilesystem, false),
		report("image-scan", ftypes.TypeContainerImage, true),
		report("rescue-scan", ftypes.TypeContainerImage, false),
	})

	require.Len(t, merged.Results, 1)
	require.Len(t, merged.Results[0].Misconfigurations, 1,
		"duplicates inside and across reports must collapse to one finding")

	only := merged.Results[0].Misconfigurations[0]
	require.Len(t, only.Sources, 3, "all three scans must be attributed")
	assert.Equal(t, "config-scan", only.Sources[0].ArtifactName)
	assert.Equal(t, "image-scan", only.Sources[1].ArtifactName)
	assert.Equal(t, "rescue-scan", only.Sources[2].ArtifactName)

	require.NotNil(t, merged.Results[0].MisconfSummary)
	assert.Equal(t, 1, merged.Results[0].MisconfSummary.Failures)
}

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{name: "relative prefix", target: "./Dockerfile", want: "Dockerfile"},
		{name: "nested path", target: "./config/../Dockerfile", want: "Dockerfile"},
		{name: "plain", target: "Dockerfile", want: "Dockerfile"},
		{name: "empty", target: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, normalizeTarget(tt.target))
		})
	}
}

func TestMerge_JSONRoundTripKeepsSources(t *testing.T) {
	report := types.Report{
		ArtifactName: "project",
		ArtifactType: ftypes.TypeFilesystem,
		Results: types.Results{
			{
				Target: "Dockerfile",
				Class:  types.ClassConfig,
				Type:   ftypes.Dockerfile,
				Misconfigurations: []types.DetectedMisconfiguration{
					{
						ID:     "AVD-DS-0001",
						Status: types.MisconfStatusFailure,
						Sources: []ftypes.FindingSource{
							{ArtifactName: "project", ArtifactType: ftypes.TypeFilesystem, Target: "Dockerfile"},
							{ArtifactName: "image:tag", ArtifactType: ftypes.TypeContainerImage, Target: "./Dockerfile"},
						},
					},
				},
			},
		},
	}

	data, err := json.Marshal(report)
	require.NoError(t, err)

	var decoded types.Report
	require.NoError(t, json.Unmarshal(data, &decoded))

	require.Len(t, decoded.Results, 1)
	require.Len(t, decoded.Results[0].Misconfigurations, 1)
	sources := decoded.Results[0].Misconfigurations[0].Sources
	require.Len(t, sources, 2)
	assert.Equal(t, "image:tag", sources[1].ArtifactName)
	assert.Equal(t, ftypes.TypeContainerImage, sources[1].ArtifactType)
}

func TestMerge_OldReportWithoutSourcesStillLoads(t *testing.T) {
	// A report produced before the Sources field existed has no such JSON key.
	oldJSON := `{
		"ArtifactName": "legacy",
		"ArtifactType": "filesystem",
		"Results": [
			{
				"Target": "Dockerfile",
				"Class": "config",
				"Misconfigurations": [
					{"ID": "AVD-DS-0001", "Status": "FAIL"}
				]
			}
		]
	}`

	var report types.Report
	require.NoError(t, json.Unmarshal([]byte(oldJSON), &report))
	require.Nil(t, report.Results[0].Misconfigurations[0].Sources,
		"old reports without Sources must decode without issues")

	merged := Merge([]types.Report{report})
	require.Len(t, merged.Results, 1)
	require.Len(t, merged.Results[0].Misconfigurations, 1)
	assert.Len(t, merged.Results[0].Misconfigurations[0].Sources, 1,
		"the merge attributes the single contributing scan")
}
