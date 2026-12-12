package resilientscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testUnits(count int) []Unit {
	units := make([]Unit, 0, count)
	for i := 0; i < count; i++ {
		units = append(units, Unit{
			ID:      string(rune('a' + i)),
			Target:  "layer-" + string(rune('a'+i)),
			Version: "sha256:test",
		})
	}
	return units
}

func testFinding(unit Unit) Finding {
	return Finding{
		ID:               "CVE-" + unit.ID,
		PkgName:          "pkg-" + unit.ID,
		InstalledVersion: "1.0.0",
		Target:           unit.Target,
		Severity:         SeverityHigh,
		Title:            "test vulnerability",
	}
}

func testScanner(t *testing.T, store Store, cfg Config) *Scanner {
	t.Helper()
	if cfg.RetryBaseDelay == 0 {
		cfg.RetryBaseDelay = time.Millisecond
	}
	if cfg.RetryMaxDelay == 0 {
		cfg.RetryMaxDelay = time.Millisecond
	}
	scanner, err := New(store, cfg)
	require.NoError(t, err)
	return scanner
}

func TestRunComplete(t *testing.T) {
	store := NewMemoryStore()
	scanner := testScanner(t, store, Config{Workers: 3})
	units := testUnits(5)

	result, err := scanner.RunUnits(context.Background(), "run-complete", units,
		func(_ context.Context, unit Unit) ([]Finding, error) {
			return []Finding{testFinding(unit)}, nil
		})
	require.NoError(t, err)
	assert.True(t, result.Complete)
	assert.False(t, result.Interrupted)
	assert.Len(t, result.Completed, len(units))
	assert.Empty(t, result.Pending)
	assert.Empty(t, result.Failed)
	assert.Len(t, result.Findings, len(units))
	for _, unit := range units {
		assert.Equal(t, 1, result.Attempts[unit.ID])
	}

	state, err := store.Load(context.Background(), "run-complete")
	require.NoError(t, err)
	assert.True(t, state.Complete)
}

func TestInterruptThenResume(t *testing.T) {
	store := NewMemoryStore()
	scanner := testScanner(t, store, Config{Workers: 1})
	units := testUnits(6)
	request := Request{RunID: "run-resume", Units: units, Signature: "test-scanner-v1"}

	runCtx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int64
	first := func(ctx context.Context, unit Unit) ([]Finding, error) {
		if calls.Add(1) == 2 {
			cancel()
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return []Finding{testFinding(unit)}, nil
	}
	result, err := scanner.Run(runCtx, request, first)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.True(t, result.Interrupted)
	assert.False(t, result.Complete)
	assert.NotEmpty(t, result.Completed)
	assert.NotEmpty(t, result.Pending)
	assert.False(t, Evaluate(result, DefaultGatePolicy()).Allowed)

	state, err := store.Load(context.Background(), request.RunID)
	require.NoError(t, err)
	completed := make(map[string]struct{})
	for id, unit := range state.Units {
		if unit.Status == UnitCompleted {
			completed[id] = struct{}{}
			assert.NotEmpty(t, unit.Findings)
		}
	}
	require.NotEmpty(t, completed)

	var resumedMu sync.Mutex
	var resumed []string
	second := func(_ context.Context, unit Unit) ([]Finding, error) {
		resumedMu.Lock()
		resumed = append(resumed, unit.ID)
		resumedMu.Unlock()
		return []Finding{testFinding(unit)}, nil
	}
	result, err = scanner.Run(context.Background(), request, second)
	require.NoError(t, err)
	assert.True(t, result.Complete)
	assert.False(t, result.Interrupted)
	assert.Empty(t, result.Pending)
	assert.Empty(t, result.Failed)
	assert.Len(t, result.Findings, len(units))
	decision := Evaluate(result, DefaultGatePolicy())
	assert.False(t, decision.Allowed)
	assert.Len(t, decision.Blocking, len(units))

	resumedMu.Lock()
	defer resumedMu.Unlock()
	for _, id := range resumed {
		assert.NotContains(t, completed, id, "completed unit %q was scanned again", id)
	}
}

func TestInterruptBeforeStartStillCheckpoints(t *testing.T) {
	store := NewMemoryStore()
	scanner := testScanner(t, store, Config{Workers: 2})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := scanner.RunUnits(ctx, "run-canceled", testUnits(3),
		func(_ context.Context, unit Unit) ([]Finding, error) {
			return []Finding{testFinding(unit)}, nil
		})
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.True(t, result.Interrupted)
	assert.False(t, result.Complete)
	assert.Len(t, result.Pending, 3)

	state, loadErr := store.Load(context.Background(), "run-canceled")
	require.NoError(t, loadErr)
	assert.False(t, state.Complete)
	assert.Len(t, state.Units, 3)
}

func TestCancellationAfterLastUnitStillSucceeds(t *testing.T) {
	scanner := testScanner(t, NewMemoryStore(), Config{Workers: 1})
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int64
	result, err := scanner.RunUnits(ctx, "run-last-unit", testUnits(3),
		func(_ context.Context, unit Unit) ([]Finding, error) {
			if calls.Add(1) == 3 {
				cancel()
			}
			return []Finding{testFinding(unit)}, nil
		})
	require.NoError(t, err)
	assert.True(t, result.Complete)
	assert.False(t, result.Interrupted)
	assert.Len(t, result.Findings, 3)
}

func TestRetriesTransientFailure(t *testing.T) {
	store := NewMemoryStore()
	scanner := testScanner(t, store, Config{Workers: 1, MaxAttempts: 3})
	units := []Unit{{ID: "u1", Target: "layer"}}
	var calls atomic.Int64

	result, err := scanner.RunUnits(context.Background(), "run-retry", units,
		func(_ context.Context, unit Unit) ([]Finding, error) {
			if calls.Add(1) < 3 {
				return []Finding{{ID: "partial", Severity: SeverityCritical}}, errors.New("temporary failure")
			}
			return []Finding{testFinding(unit)}, nil
		})
	require.NoError(t, err)
	assert.Equal(t, int64(3), calls.Load())
	assert.True(t, result.Complete)
	assert.Equal(t, 3, result.Attempts["u1"])
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "CVE-u1", result.Findings[0].ID)
}

func TestPermanentFailureIsNotRetried(t *testing.T) {
	store := NewMemoryStore()
	scanner := testScanner(t, store, Config{Workers: 1, MaxAttempts: 3})
	var calls atomic.Int64

	result, err := scanner.RunUnits(context.Background(), "run-permanent",
		[]Unit{{ID: "u1"}},
		func(_ context.Context, _ Unit) ([]Finding, error) {
			calls.Add(1)
			return nil, Permanent(errors.New("malformed archive"))
		})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrIncomplete)
	assert.Equal(t, int64(1), calls.Load())
	assert.False(t, result.Complete)
	require.Len(t, result.Failed, 1)
	assert.False(t, result.Failed[0].Retryable)
	assert.False(t, Evaluate(result, DefaultGatePolicy()).Allowed)
}

func TestSpecMismatchDoesNotReuseCheckpoint(t *testing.T) {
	store := NewMemoryStore()
	scanner := testScanner(t, store, Config{Workers: 1})
	firstUnits := []Unit{{ID: "a"}, {ID: "b"}}
	_, err := scanner.RunUnits(context.Background(), "run-spec", firstUnits,
		func(_ context.Context, unit Unit) ([]Finding, error) {
			return []Finding{testFinding(unit)}, nil
		})
	require.NoError(t, err)

	var calls atomic.Int64
	result, err := scanner.RunUnits(context.Background(), "run-spec",
		[]Unit{{ID: "a"}, {ID: "c"}},
		func(_ context.Context, unit Unit) ([]Finding, error) {
			calls.Add(1)
			return []Finding{testFinding(unit)}, nil
		})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSpecMismatch)
	assert.Equal(t, int64(0), calls.Load())
	assert.False(t, result.Complete)
}

func TestZeroUnitsIsComplete(t *testing.T) {
	scanner := testScanner(t, NewMemoryStore(), Config{Workers: 2})
	result, err := scanner.RunUnits(context.Background(), "run-empty", nil,
		func(_ context.Context, _ Unit) ([]Finding, error) {
			t.Fatal("scan function must not be called")
			return nil, nil
		})
	require.NoError(t, err)
	assert.True(t, result.Complete)
	assert.Empty(t, result.Findings)
}

func TestFileStoreResumeAcrossScannerInstances(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)
	units := testUnits(4)
	request := Request{RunID: "run-file", Units: units, Signature: "file-v1"}
	scanner := testScanner(t, store, Config{Workers: 1})

	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int64
	result, err := scanner.Run(ctx, request,
		func(ctx context.Context, unit Unit) ([]Finding, error) {
			if calls.Add(1) == 2 {
				cancel()
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return []Finding{testFinding(unit)}, nil
		})
	require.Error(t, err)
	assert.True(t, result.Interrupted)

	path := filepath.Join(dir, "run-file.json")
	info, statErr := os.Stat(path)
	require.NoError(t, statErr)
	assert.NotZero(t, info.Size())

	reopened, err := NewFileStore(dir)
	require.NoError(t, err)
	resumedScanner := testScanner(t, reopened, Config{Workers: 1})
	result, err = resumedScanner.Run(context.Background(), request,
		func(_ context.Context, unit Unit) ([]Finding, error) {
			return []Finding{testFinding(unit)}, nil
		})
	require.NoError(t, err)
	assert.True(t, result.Complete)
	assert.Len(t, result.Findings, len(units))
}

func TestMergeFindingsPreservesHighestSeverity(t *testing.T) {
	low := Finding{ID: "CVE-1", PkgName: "p", InstalledVersion: "1", Severity: SeverityLow}
	high := low
	high.Severity = SeverityCritical
	merged := MergeFindings([]Finding{low, high, high})
	require.Len(t, merged, 1)
	assert.Equal(t, SeverityCritical, merged[0].Severity)
}
