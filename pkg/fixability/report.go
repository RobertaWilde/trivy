package fixability

import (
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

// ConstraintIndex maps an ecosystem + package name to the constraints declared
// in manifest/lock files. Callers build it from the analyzed applications; a
// missing entry means "no constraints known", which yields StatusUnknown rather
// than a wrong fixable/unfixable verdict.
type ConstraintIndex map[ConstraintKey][]Constraint

// ConstraintKey identifies one package within one ecosystem.
type ConstraintKey struct {
	Ecosystem ftypes.LangType
	PkgName   string
}

// Add registers a constraint for the given package.
func (idx ConstraintIndex) Add(ecosystem ftypes.LangType, pkgName, source, raw string) {
	if raw == "" {
		return
	}
	key := ConstraintKey{Ecosystem: ecosystem, PkgName: pkgName}
	idx[key] = append(idx[key], Constraint{Source: source, Raw: raw})
}

// AnalyzeReport derives feasibility for every vulnerability in report and
// writes the verdict back onto each DetectedVulnerability.Fixability field.
// The returned results are the same verdicts in result order, ready for the
// "发现-候选修复版本-约束-可行性" table.
func AnalyzeReport(report *types.Report, index ConstraintIndex) []Result {
	engine := NewEngine()
	return AnalyzeReportWithEngine(engine, report, index)
}

// AnalyzeReportWithEngine is AnalyzeReport with an injected engine, allowing
// callers to reuse the parsed-constraint cache across several reports.
func AnalyzeReportWithEngine(engine *Engine, report *types.Report, index ConstraintIndex) []Result {
	var findings []Finding
	var positions []resultPosition

	for resultIdx := range report.Results {
		result := &report.Results[resultIdx]
		for vulnIdx := range result.Vulnerabilities {
			vuln := &result.Vulnerabilities[vulnIdx]
			findings = append(findings, NewFinding(
				vuln.VulnerabilityID,
				result.Type,
				vuln.PkgName,
				vuln.InstalledVersion,
				vuln.FixedVersion,
				index[ConstraintKey{Ecosystem: result.Type, PkgName: vuln.PkgName}],
			))
			positions = append(positions, resultPosition{result: resultIdx, vuln: vulnIdx})
		}
	}

	results := engine.DeriveMany(findings)
	for i, r := range results {
		report.Results[positions[i].result].Vulnerabilities[positions[i].vuln].Fixability = toDTO(r)
	}
	return results
}

type resultPosition struct {
	result int
	vuln   int
}

func toDTO(r Result) *types.Fixability {
	dto := &types.Fixability{
		Status:           string(r.Status),
		Reason:           string(r.Reason),
		Message:          r.Message,
		FeasibleVersions: append([]string(nil), r.FeasibleVersions...),
	}
	for _, c := range r.Candidates {
		if c.Feasible || c.ParseError != "" || len(c.ViolatedConstraints) == 0 {
			continue
		}
		raws := make([]string, 0, len(c.ViolatedConstraints))
		for _, v := range c.ViolatedConstraints {
			raws = append(raws, v.Raw)
		}
		dto.RejectedVersions = append(dto.RejectedVersions, types.RejectedFix{
			Version:             c.Version,
			ViolatedConstraints: raws,
		})
	}
	if len(dto.FeasibleVersions) == 0 {
		dto.FeasibleVersions = nil
	}
	return dto
}
