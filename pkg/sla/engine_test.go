package sla_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/clock"
	"github.com/aquasecurity/trivy/pkg/sla"
)

var baseTime = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func newEngineWithFinding(t *testing.T, ctx context.Context, deadline time.Time) *sla.Engine {
	t.Helper()
	e := sla.NewEngine()
	err := e.Register(ctx, sla.Finding{
		ID:              "f-1",
		VulnerabilityID: "CVE-2026-0001",
		PkgName:         "openssl",
		Severity:        "CRITICAL",
		Deadline:        deadline,
	})
	require.NoError(t, err)
	return e
}

func TestTransitionAudit(t *testing.T) {
	ctx := clock.With(context.Background(), baseTime)
	e := newEngineWithFinding(t, ctx, baseTime.Add(7*24*time.Hour))
	_, err := e.Transition(ctx, "f-1", sla.StateInProgress, "alice", "triage accepted")
	require.NoError(t, err)

	ctx = clock.With(context.Background(), baseTime.Add(8*24*time.Hour))
	migrated, err := e.MigrateExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, migrated)

	_, err = e.Transition(ctx, "f-1", sla.StateClosed, "bob", "fixed in 3.0.1")
	require.NoError(t, err)

	f, err := e.Get("f-1")
	require.NoError(t, err)
	assert.Equal(t, sla.StateClosed, f.State)

	history, err := e.History("f-1")
	require.NoError(t, err)
	require.Len(t, history, 3)
	assert.Equal(t, sla.TransitionRecord{
		FindingID: "f-1",
		From:      sla.StatePending,
		To:        sla.StateInProgress,
		At:        baseTime,
		Actor:     "alice",
		Reason:    "triage accepted",
	}, history[0])
	assert.Equal(t, sla.StateInProgress, history[1].From)
	assert.Equal(t, sla.StateOverdue, history[1].To)
	assert.Equal(t, sla.ActorSystem, history[1].Actor)
	assert.Equal(t, sla.StateOverdue, history[2].From)
	assert.Equal(t, sla.StateClosed, history[2].To)
}

func TestTransitionRollbackRejected(t *testing.T) {
	ctx := clock.With(context.Background(), baseTime)
	e := newEngineWithFinding(t, ctx, baseTime.Add(-time.Hour)) // already expired
	migrated, err := e.MigrateExpired(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, migrated)

	// A rollback request (overdue -> in_progress) must be rejected.
	_, err = e.Transition(ctx, "f-1", sla.StateInProgress, "alice", "please reopen")
	require.ErrorIs(t, err, sla.ErrIllegalTransition)

	// State and history are untouched by the rejected request.
	f, err := e.Get("f-1")
	require.NoError(t, err)
	assert.Equal(t, sla.StateOverdue, f.State)
	history, err := e.History("f-1")
	require.NoError(t, err)
	assert.Len(t, history, 1) // only the expiry migration
}

func TestMigrateExpiredExactlyAtDeadline(t *testing.T) {
	ctx := clock.With(context.Background(), baseTime)
	e := sla.NewEngine()
	// Deadline exactly equal to now counts as expired.
	require.NoError(t, e.Register(ctx, sla.Finding{ID: "at-deadline", Deadline: baseTime}))
	// One nanosecond before the deadline: still active.
	require.NoError(t, e.Register(ctx, sla.Finding{ID: "before-deadline", Deadline: baseTime.Add(time.Nanosecond)}))
	// Already past the deadline.
	require.NoError(t, e.Register(ctx, sla.Finding{ID: "past-deadline", Deadline: baseTime.Add(-time.Nanosecond)}))

	migrated, err := e.MigrateExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, migrated)

	for _, id := range []string{"at-deadline", "past-deadline"} {
		f, err := e.Get(id)
		require.NoError(t, err)
		assert.Equal(t, sla.StateOverdue, f.State, id)
	}
	f, err := e.Get("before-deadline")
	require.NoError(t, err)
	assert.Equal(t, sla.StatePending, f.State)
}

func TestMigrateExpiredSkipsClosed(t *testing.T) {
	ctx := clock.With(context.Background(), baseTime)
	e := newEngineWithFinding(t, ctx, baseTime.Add(-time.Hour))
	_, err := e.Transition(ctx, "f-1", sla.StateClosed, "alice", "false positive")
	require.NoError(t, err)

	migrated, err := e.MigrateExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, migrated)
	f, err := e.Get("f-1")
	require.NoError(t, err)
	assert.Equal(t, sla.StateClosed, f.State)
}

func TestUpdateDeadlineShortened(t *testing.T) {
	ctx := clock.With(context.Background(), baseTime)
	e := newEngineWithFinding(t, ctx, baseTime.Add(30*24*time.Hour))

	// Shortening the deadline, but still in the future: no migration.
	f, err := e.UpdateDeadline(ctx, "f-1", baseTime.Add(7*24*time.Hour), "carol", "policy tightened")
	require.NoError(t, err)
	assert.Equal(t, sla.StatePending, f.State)
	history, err := e.History("f-1")
	require.NoError(t, err)
	assert.Empty(t, history)

	// Shortening the deadline into the past: migrates to overdue immediately.
	f, err = e.UpdateDeadline(ctx, "f-1", baseTime.Add(-time.Hour), "carol", "policy tightened again")
	require.NoError(t, err)
	assert.Equal(t, sla.StateOverdue, f.State)
	assert.Equal(t, baseTime.Add(-time.Hour), f.Deadline)

	history, err = e.History("f-1")
	require.NoError(t, err)
	require.Len(t, history, 1)
	assert.Equal(t, sla.StatePending, history[0].From)
	assert.Equal(t, sla.StateOverdue, history[0].To)
	assert.Equal(t, "carol", history[0].Actor)
	assert.Equal(t, "policy tightened again", history[0].Reason)

	// Extending the deadline of an overdue finding never rolls the state back.
	f, err = e.UpdateDeadline(ctx, "f-1", baseTime.Add(24*time.Hour), "carol", "exception granted")
	require.NoError(t, err)
	assert.Equal(t, sla.StateOverdue, f.State)
}

func TestConcurrentMigrationSameFinding(t *testing.T) {
	ctx := clock.With(context.Background(), baseTime)
	e := sla.NewEngine()

	const findings = 100
	for i := range findings {
		require.NoError(t, e.Register(ctx, sla.Finding{
			ID:       fmt.Sprintf("f-%d", i),
			Deadline: baseTime.Add(-time.Hour), // all expired
		}))
	}

	// Hammer the same store from many goroutines: batch expiry migrations
	// racing with manual transitions on the same findings.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.MigrateExpired(ctx)
		}()
	}
	for i := range findings {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.Transition(ctx, fmt.Sprintf("f-%d", i), sla.StateOverdue, "alice", "manual escalation")
		}()
	}
	wg.Wait()

	// Every finding is overdue with exactly one audited migration:
	// concurrent migrations of the same finding are serialized.
	for i := range findings {
		id := fmt.Sprintf("f-%d", i)
		f, err := e.Get(id)
		require.NoError(t, err)
		assert.Equal(t, sla.StateOverdue, f.State, id)
		history, err := e.History(id)
		require.NoError(t, err)
		assert.Len(t, history, 1, id)
	}
}

func TestMigrateExpiredPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance test in short mode")
	}
	ctx := clock.With(context.Background(), baseTime)
	e := sla.NewEngine()

	const n = 100_000
	for i := range n {
		require.NoError(t, e.Register(ctx, sla.Finding{
			ID:       fmt.Sprintf("f-%d", i),
			Deadline: baseTime.Add(-time.Hour),
		}))
	}

	start := time.Now()
	migrated, err := e.MigrateExpired(ctx)
	elapsed := time.Since(start)
	require.NoError(t, err)
	assert.Equal(t, n, migrated)
	assert.Less(t, elapsed, time.Second, "migrating %d findings took %s", n, elapsed)
}

func BenchmarkMigrateExpired(b *testing.B) {
	ctx := clock.With(context.Background(), baseTime)
	for b.Loop() {
		b.StopTimer()
		e := sla.NewEngine()
		for i := range 100_000 {
			_ = e.Register(ctx, sla.Finding{
				ID:       fmt.Sprintf("f-%d", i),
				Deadline: baseTime.Add(-time.Hour),
			})
		}
		b.StartTimer()
		_, _ = e.MigrateExpired(ctx)
	}
}
