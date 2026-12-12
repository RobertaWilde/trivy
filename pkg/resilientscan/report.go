package resilientscan

import trivyTypes "github.com/aquasecurity/trivy/pkg/types"

// FindingsFromReport converts a Trivy report into the engine's compact finding
// representation. It keeps every vulnerability; deduplication happens later
// with severity-preserving semantics.
func FindingsFromReport(report trivyTypes.Report) []Finding {
	var findings []Finding
	for _, result := range report.Results {
		for _, vuln := range result.Vulnerabilities {
			findings = append(findings, Finding{
				ID:               vuln.VulnerabilityID,
				PkgName:          vuln.PkgName,
				InstalledVersion: vuln.InstalledVersion,
				FixedVersion:     vuln.FixedVersion,
				PkgPath:          vuln.PkgPath,
				Target:           result.Target,
				Severity:         ParseSeverity(vuln.Severity),
				Title:            vuln.Title,
				PrimaryURL:       vuln.PrimaryURL,
			})
		}
	}
	return MergeFindings(findings)
}

// EvaluateReport applies the fail-closed gate to a Trivy report. complete must
// come from the orchestrator that produced the report; a report alone cannot
// prove that every scan unit finished.
func EvaluateReport(report trivyTypes.Report, complete bool, policy GatePolicy) Decision {
	return Evaluate(Result{
		Findings: FindingsFromReport(report),
		Complete: complete,
	}, policy)
}
