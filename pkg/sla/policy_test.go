package sla_test

import (
	"context"
	"testing"
	"time"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/clock"
	"github.com/aquasecurity/trivy/pkg/sla"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestPolicyDeadline(t *testing.T) {
	p := sla.DefaultPolicy()
	tests := []struct {
		name     string
		severity string
		want     time.Duration
	}{
		{name: "critical", severity: "CRITICAL", want: 7 * 24 * time.Hour},
		{name: "high", severity: "HIGH", want: 30 * 24 * time.Hour},
		{name: "medium", severity: "MEDIUM", want: 90 * 24 * time.Hour},
		{name: "low", severity: "LOW", want: 180 * 24 * time.Hour},
		{name: "mixed case", severity: "Critical", want: 7 * 24 * time.Hour},
		{name: "unknown falls back to default", severity: "UNKNOWN", want: 90 * 24 * time.Hour},
		{name: "empty falls back to default", severity: "", want: 90 * 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := p.Deadline(tt.severity, baseTime)
			assert.Equal(t, baseTime.Add(tt.want), got)
		})
	}
}

func TestRegisterVulnerability(t *testing.T) {
	ctx := clock.With(context.Background(), baseTime)
	e := sla.NewEngine()

	vuln := types.DetectedVulnerability{
		VulnerabilityID: "CVE-2026-0001",
		PkgName:         "openssl",
		Fingerprint:     "fp-123",
		Vulnerability: dbTypes.Vulnerability{
			Severity: "HIGH",
		},
	}
	require.NoError(t, e.RegisterVulnerability(ctx, sla.DefaultPolicy(), vuln, baseTime))

	f, err := e.Get("fp-123")
	require.NoError(t, err)
	assert.Equal(t, "CVE-2026-0001", f.VulnerabilityID)
	assert.Equal(t, "openssl", f.PkgName)
	assert.Equal(t, "HIGH", f.Severity)
	assert.Equal(t, sla.StatePending, f.State)
	assert.Equal(t, baseTime.Add(30*24*time.Hour), f.Deadline)

	// Without a fingerprint, the ID falls back to vulnerability ID + package.
	vuln.Fingerprint = ""
	require.NoError(t, e.RegisterVulnerability(ctx, sla.DefaultPolicy(), vuln, baseTime))
	_, err = e.Get("CVE-2026-0001:openssl")
	require.NoError(t, err)
}
