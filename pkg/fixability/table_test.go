package fixability

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestTable_RendersFourColumns(t *testing.T) {
	engine := NewEngine()
	findings := []Finding{
		{
			VulnerabilityID:        "CVE-FIX",
			Ecosystem:              ftypes.Npm,
			PkgName:                "lodash",
			InstalledVersion:       "4.17.20",
			CandidateFixedVersions: []string{"4.17.21"},
			Constraints:            []Constraint{{Source: "package.json", Raw: "^4.17.0"}},
		},
		{
			VulnerabilityID:        "CVE-BLOCKED",
			Ecosystem:              ftypes.Npm,
			PkgName:                "left-pad",
			InstalledVersion:       "1.3.0",
			CandidateFixedVersions: []string{"2.0.0"},
			Constraints:            []Constraint{{Source: "package.json", Raw: "^1.0.0"}},
		},
	}

	results := engine.DeriveMany(findings)
	table := NewTable(results)

	assert.Len(t, table.Rows(), 2)

	var sb strings.Builder
	requireNoErr(t, table.Render(&sb))
	out := sb.String()

	assert.Contains(t, out, "发现 | 候选修复版本 | 约束 | 可行性")
	assert.Contains(t, out, "CVE-FIX")
	assert.Contains(t, out, "fixable")
	assert.Contains(t, out, "CVE-BLOCKED")
	assert.Contains(t, out, "unfixable")
	assert.Contains(t, out, "4.17.21 ✓")
	assert.Contains(t, out, "2.0.0 ✗")
	assert.Contains(t, out, "^1.0.0 [package.json]")

	// Rows must be computed before rendering: the renderer never derives.
	empty := NewTable(nil)
	assert.Empty(t, empty.Rows())
}

func requireNoErr(t *testing.T, err error) {
	t.Helper()
	assert.NoError(t, err)
}
