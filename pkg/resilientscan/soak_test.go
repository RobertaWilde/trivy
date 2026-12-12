package resilientscan

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWeekLongSoakNoMissedHighFindings(t *testing.T) {
	images := DefaultSoakImages(3, 12)
	report, err := RunSoak(context.Background(), images, SoakOptions{
		Duration:        7 * 24 * time.Hour,
		Interval:        time.Hour,
		Workers:         8,
		UnitLatency:     200 * time.Microsecond,
		InterruptEvery:  11,
		FailEvery:       5,
		ResumeAttempts:  3,
		CheckpointEvery: 1,
		LatencySLO:      DefaultLatencySLO,
	})
	require.NoError(t, err)

	t.Logf("rounds=%d runs=%d complete=%d interrupted=%d resumed=%d retried_units=%d p99=%s",
		report.Rounds, report.Runs, report.CompleteRuns, report.InterruptedRuns,
		report.ResumedRuns, report.RetriedUnits, report.Latency.P99)
	assert.Equal(t, 168, report.Rounds)
	assert.Greater(t, report.Runs, 168)
	assert.Greater(t, report.CompleteRuns, 0)
	assert.Greater(t, report.InterruptedRuns, 0)
	assert.Greater(t, report.RetriedUnits, 0)
	assert.Empty(t, report.MissedHigh)
	assert.Zero(t, report.FalseAllows)
	assert.Zero(t, report.SLOViolations)
	assert.LessOrEqual(t, report.Latency.P99, DefaultLatencySLO)
	assert.True(t, report.OK())
}

func TestSoakAuditDetectsInjectedMiss(t *testing.T) {
	images := DefaultSoakImages(1, 12)
	report, err := RunSoak(context.Background(), images, SoakOptions{
		Duration:        6 * time.Hour,
		Interval:        time.Hour,
		Workers:         4,
		DropEvery:       2,
		CheckpointEvery: 1,
		LatencySLO:      DefaultLatencySLO,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, report.MissedHigh)
	assert.False(t, report.OK())
}

func TestSoakAllowsCleanCompleteRuns(t *testing.T) {
	image := SoakImage{
		Name: "registry.example/clean:latest",
		Units: []Unit{
			{ID: "u1", Target: "clean-1"},
			{ID: "u2", Target: "clean-2"},
		},
		Expected: []Finding{
			{
				ID:       "CVE-MEDIUM-1",
				PkgName:  "pkg",
				Target:   "clean-1",
				Severity: SeverityMedium,
			},
		},
	}
	report, err := RunSoak(context.Background(), []SoakImage{image}, SoakOptions{
		Duration:        6 * time.Hour,
		Interval:        time.Hour,
		Workers:         2,
		InterruptEvery:  7,
		ResumeAttempts:  2,
		CheckpointEvery: 1,
		LatencySLO:      DefaultLatencySLO,
	})
	require.NoError(t, err)
	assert.Greater(t, report.CompleteRuns, 0)
	assert.Greater(t, report.GateAllowed, 0)
	assert.Zero(t, report.FalseAllows)
	assert.Empty(t, report.MissedHigh)
	assert.True(t, report.OK())
}

func TestSoakInterruptedRunsNeverPassGate(t *testing.T) {
	images := DefaultSoakImages(1, 12)
	report, err := RunSoak(context.Background(), images, SoakOptions{
		Duration:        6 * time.Hour,
		Interval:        time.Hour,
		Workers:         4,
		InterruptEvery:  1,
		ResumeAttempts:  1,
		CheckpointEvery: 1,
		LatencySLO:      DefaultLatencySLO,
	})
	require.NoError(t, err)
	assert.Zero(t, report.FalseAllows)
	assert.Greater(t, report.InterruptedRuns, 0)
	assert.Zero(t, report.CompleteRuns)
	assert.Zero(t, report.GateAllowed)
}
