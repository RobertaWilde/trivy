package merge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/types"
)

// projectExpectation is the manually verified expected result of merging the
// config and image reports of one project.
//
// Every fixture project contains the same overlap pattern:
//   - 3 misconfigs in the config report + 3 in the image report, 2 of which are
//     the same issues -> 4 unique misconfigurations after the merge
//   - 1 vulnerability and 1 secret that only exist in the image report
//
// So each merged report must contain 6 findings in total (4 misconfigs + 1
// vulnerability + 1 secret), while the two input reports contain 8 findings.
type projectExpectation struct {
	name              string
	imageArtifact     string
	wantTotalFindings int
	wantMisconfigs    int
	wantSharedRules   []string // rules present in both reports, counted once
	wantConfigOnly    []string // rules present only in the config report
	wantImageOnly     []string // rules present only in the image report
}

func projectExpectations() []projectExpectation {
	return []projectExpectation{
		{
			name:              "billing-api",
			imageArtifact:     "billing:1.4.0",
			wantTotalFindings: 6,
			wantMisconfigs:    4,
			wantSharedRules:   []string{"AVD-DS-0001", "AVD-DS-0002"},
			wantConfigOnly:    []string{"AVD-DS-0010"},
			wantImageOnly:     []string{"AVD-DS-0020"},
		},
		{
			name:              "auth-service",
			imageArtifact:     "auth:2.0.1",
			wantTotalFindings: 6,
			wantMisconfigs:    4,
			wantSharedRules:   []string{"AVD-DS-0001", "AVD-DS-0002"},
			wantConfigOnly:    []string{"AVD-DS-0010"},
			wantImageOnly:     []string{"AVD-DS-0020"},
		},
		{
			name:              "web-frontend",
			imageArtifact:     "web:3.2.7",
			wantTotalFindings: 6,
			wantMisconfigs:    4,
			wantSharedRules:   []string{"AVD-DS-0001", "AVD-DS-0002"},
			wantConfigOnly:    []string{"AVD-DS-0010"},
			wantImageOnly:     []string{"AVD-DS-0020"},
		},
	}
}

func TestRun_ThreeProjects(t *testing.T) {
	for _, tc := range projectExpectations() {
		t.Run(tc.name, func(t *testing.T) {
			projectDir := filepath.Join("testdata", "projects", tc.name)
			outputPath := filepath.Join(t.TempDir(), "merged.json")

			opts := flag.Options{
				GlobalOptions: flag.GlobalOptions{
					Timeout: 0,
				},
				ReportOptions: flag.ReportOptions{
					Format: types.FormatJSON,
					Output: outputPath,
				},
				MergeOptions: flag.MergeOptions{
					Inputs: []string{
						filepath.Join(projectDir, "config-"+tc.name+".json"),
						filepath.Join(projectDir, "image-"+tc.name+".json"),
					},
				},
			}

			require.NoError(t, Run(t.Context(), opts))

			data, err := os.ReadFile(outputPath)
			require.NoError(t, err)

			var merged types.Report
			require.NoError(t, json.Unmarshal(data, &merged))

			// The merged report keeps the first report header.
			assert.Equal(t, tc.name, merged.ArtifactName)
			assert.Equal(t, ftypes.TypeFilesystem, merged.ArtifactType)

			total := 0
			var misconfResult *types.Result
			for i := range merged.Results {
				result := &merged.Results[i]
				total += len(result.Misconfigurations) +
					len(result.Vulnerabilities) +
					len(result.Secrets) +
					len(result.Licenses) +
					len(result.CryptoFindings)
				if result.Class == types.ClassConfig {
					misconfResult = result
				}
			}
			assert.Equal(t, tc.wantTotalFindings, total, "every issue counted once")

			require.NotNil(t, misconfResult)
			require.Len(t, misconfResult.Misconfigurations, tc.wantMisconfigs)
			require.NotNil(t, misconfResult.MisconfSummary)
			assert.Equal(t, tc.wantMisconfigs, misconfResult.MisconfSummary.Failures,
				"summary must be rebuilt from the deduplicated findings")

			byID := make(map[string]types.DetectedMisconfiguration)
			for _, m := range misconfResult.Misconfigurations {
				byID[m.ID] = m
			}

			// Shared rules: one finding, but attributed to both scans, and the
			// image-side layer evidence is retained.
			for _, ruleID := range tc.wantSharedRules {
				m, ok := byID[ruleID]
				require.True(t, ok, "shared rule %s must exist once", ruleID)
				assert.Len(t, m.Sources, 2, "shared rule %s must retain both sources", ruleID)
				assert.NotEmpty(t, m.Layer.Digest, "shared rule %s must retain image evidence", ruleID)

				var artifactNames []string
				for _, source := range m.Sources {
					artifactNames = append(artifactNames, source.ArtifactName)
				}
				assert.Contains(t, artifactNames, tc.name)
				assert.Contains(t, artifactNames, tc.imageArtifact)
			}

			// Rules that exist on only one side carry a single source.
			for _, ruleID := range tc.wantConfigOnly {
				m, ok := byID[ruleID]
				require.True(t, ok)
				require.Len(t, m.Sources, 1)
				assert.Equal(t, ftypes.TypeFilesystem, m.Sources[0].ArtifactType)
			}
			for _, ruleID := range tc.wantImageOnly {
				m, ok := byID[ruleID]
				require.True(t, ok)
				require.Len(t, m.Sources, 1)
				assert.Equal(t, ftypes.TypeContainerImage, m.Sources[0].ArtifactType)
			}

			// The HEALTHCHECK duplicate also keeps the image-side occurrence.
			assert.NotEmpty(t, byID["AVD-DS-0001"].CauseMetadata.Occurrences)

			// Non-misconfig findings from the image report are preserved.
			counts := countByClass(merged.Results)
			assert.Equal(t, 1, counts[types.ClassLangPkg])
			assert.Equal(t, 1, counts[types.ClassSecret])
		})
	}
}

func TestRun_RejectsSingleReport(t *testing.T) {
	err := Run(t.Context(), flag.Options{
		MergeOptions: flag.MergeOptions{
			Inputs: []string{"only-one.json"},
		},
	})
	assert.ErrorContains(t, err, "at least two JSON report files")
}

func countByClass(results types.Results) map[types.ResultClass]int {
	counts := make(map[types.ResultClass]int)
	for _, result := range results {
		counts[result.Class] += len(result.Vulnerabilities) + len(result.Secrets)
	}
	return counts
}
