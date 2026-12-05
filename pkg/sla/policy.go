package sla

import (
	"context"
	"strings"
	"time"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

// Policy maps severities to remediation windows. It is deliberately
// orthogonal to the existing rego-based policy engine (pkg/policy): it only
// decides how deadline are assigned to findings and never filters or
// modifies scan results, so it stays compatible with existing policies.
type Policy struct {
	// Windows maps an upper-cased severity name (CRITICAL, HIGH, ...) to the
	// remediation window granted after detection.
	Windows map[string]time.Duration
	// DefaultWindow is used for findings with an unknown or empty severity.
	DefaultWindow time.Duration
}

// DefaultPolicy returns the built-in remediation windows.
func DefaultPolicy() Policy {
	return Policy{
		Windows: map[string]time.Duration{
			dbTypes.SeverityCritical.String(): 7 * 24 * time.Hour,
			dbTypes.SeverityHigh.String():     30 * 24 * time.Hour,
			dbTypes.SeverityMedium.String():   90 * 24 * time.Hour,
			dbTypes.SeverityLow.String():      180 * 24 * time.Hour,
		},
		DefaultWindow: 90 * 24 * time.Hour,
	}
}

// Deadline computes the remediation deadline for a finding with the given
// severity detected at `detectedAt`. Severity matching is case-insensitive;
// unknown severities fall back to DefaultWindow.
func (p Policy) Deadline(severity string, detectedAt time.Time) time.Time {
	window, ok := p.Windows[strings.ToUpper(severity)]
	if !ok {
		window = p.DefaultWindow
	}
	return detectedAt.Add(window)
}

// FindingFromVulnerability builds a Finding from a detected vulnerability,
// assigning the deadline according to the policy. The vulnerability
// fingerprint is used as the finding ID when available.
func (p Policy) FindingFromVulnerability(vuln types.DetectedVulnerability, detectedAt time.Time) Finding {
	id := vuln.Fingerprint
	if id == "" {
		id = vuln.VulnerabilityID + ":" + vuln.PkgName
	}
	return Finding{
		ID:              id,
		VulnerabilityID: vuln.VulnerabilityID,
		PkgName:         vuln.PkgName,
		Severity:        strings.ToUpper(vuln.Severity),
		Deadline:        p.Deadline(vuln.Severity, detectedAt),
		State:           StatePending,
	}
}

// RegisterVulnerability registers a detected vulnerability with the engine,
// deriving its deadline from the policy and the detection time.
func (e *Engine) RegisterVulnerability(ctx context.Context, p Policy, vuln types.DetectedVulnerability, detectedAt time.Time) error {
	return e.Register(ctx, p.FindingFromVulnerability(vuln, detectedAt))
}
