package resilientscan

import "fmt"

// GatePolicy controls fail-closed severity gating.
type GatePolicy struct {
	// BlockAt is the lowest severity that blocks the gate. Empty defaults to
	// HIGH.
	BlockAt Severity
	// AllowIncomplete should only be set for diagnostics. A production gate
	// must reject interrupted or incomplete scans.
	AllowIncomplete bool
	// AllowUnknown lets UNKNOWN severities through. The default is false so an
	// unclassified finding cannot hide a potential high-severity issue.
	AllowUnknown bool
}

// DefaultGatePolicy blocks HIGH and CRITICAL findings and fails closed on
// incomplete scans and unknown severities.
func DefaultGatePolicy() GatePolicy {
	return GatePolicy{BlockAt: SeverityHigh}
}

// Decision is the gate outcome.
type Decision struct {
	Allowed    bool      `json:"allowed"`
	Reason     string    `json:"reason"`
	Incomplete bool      `json:"incomplete,omitempty"`
	Blocking   []Finding `json:"blocking,omitempty"`
}

// Evaluate decides whether a scan result may pass a CI gate.
//
// The gate first requires a complete, non-interrupted result with no pending
// or failed units. Only then does it evaluate severities. This ordering is the
// key safety property: missing findings cannot be interpreted as a clean scan.
func Evaluate(result Result, policy GatePolicy) Decision {
	if policy.BlockAt == "" {
		policy.BlockAt = SeverityHigh
	}
	if !policy.AllowIncomplete {
		switch {
		case result.Interrupted:
			return Decision{
				Allowed:    false,
				Incomplete: true,
				Reason:     "scan interrupted before every unit completed",
			}
		case !result.Complete:
			return Decision{
				Allowed:    false,
				Incomplete: true,
				Reason:     fmt.Sprintf("scan incomplete: %d pending, %d failed", len(result.Pending), len(result.Failed)),
			}
		}
	}

	var blocking []Finding
	var unknown []Finding
	for _, finding := range result.Findings {
		if finding.Severity == SeverityUnknown {
			if !policy.AllowUnknown {
				unknown = append(unknown, finding)
			}
			continue
		}
		if finding.Severity.AtLeast(policy.BlockAt) {
			blocking = append(blocking, finding)
		}
	}
	if len(blocking) > 0 {
		return Decision{
			Allowed:  false,
			Reason:   fmt.Sprintf("%d finding(s) at or above %s", len(blocking), policy.BlockAt),
			Blocking: blocking,
		}
	}
	if len(unknown) > 0 {
		return Decision{
			Allowed:  false,
			Reason:   fmt.Sprintf("%d finding(s) have unknown severity", len(unknown)),
			Blocking: unknown,
		}
	}
	return Decision{Allowed: true, Reason: "scan complete and no blocking findings"}
}

// Gate is a convenience wrapper around Evaluate.
func Gate(result Result, policy GatePolicy) error {
	decision := Evaluate(result, policy)
	if decision.Allowed {
		return nil
	}
	return fmt.Errorf("scan gate rejected: %s", decision.Reason)
}
