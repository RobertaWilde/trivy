package resilientscan

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConcurrentRunsWithDistinctIDs(t *testing.T) {
	store := NewMemoryStore()
	scanner := testScanner(t, store, Config{Workers: 4})
	const runs = 32
	const unitsPerRun = 5

	var wg sync.WaitGroup
	errs := make(chan error, runs)
	for i := 0; i < runs; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			units := make([]Unit, 0, unitsPerRun)
			for j := 0; j < unitsPerRun; j++ {
				units = append(units, Unit{ID: fmt.Sprintf("u-%d-%d", index, j)})
			}
			result, err := scanner.RunUnits(context.Background(), fmt.Sprintf("run-%02d", index), units,
				func(_ context.Context, unit Unit) ([]Finding, error) {
					return []Finding{testFinding(unit)}, nil
				})
			if err != nil {
				errs <- err
				return
			}
			if !result.Complete || len(result.Findings) != unitsPerRun {
				errs <- fmt.Errorf("run %d incomplete: %+v", index, result)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, runs, store.Len())
}

func TestConcurrentSameRunAcrossScanners(t *testing.T) {
	store := NewMemoryStore()
	cfg := Config{Workers: 4, RetryBaseDelay: time.Millisecond, RetryMaxDelay: time.Millisecond}
	first := testScanner(t, store, cfg)
	second := testScanner(t, store, cfg)
	units := testUnits(16)
	request := Request{RunID: "run-shared", Units: units, Signature: "shared-v1"}
	var calls atomic.Int64
	scan := func(_ context.Context, unit Unit) ([]Finding, error) {
		calls.Add(1)
		time.Sleep(500 * time.Microsecond)
		return []Finding{testFinding(unit)}, nil
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]Result, 2)
	errs := make([]error, 2)
	for i, scanner := range []*Scanner{first, second} {
		wg.Add(1)
		go func(index int, scanner *Scanner) {
			defer wg.Done()
			<-start
			results[index], errs[index] = scanner.Run(context.Background(), request, scan)
		}(i, scanner)
	}
	close(start)
	wg.Wait()

	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	assert.True(t, results[0].Complete)
	assert.True(t, results[1].Complete)
	assert.Equal(t, len(units), len(results[0].Findings))
	assert.Equal(t, len(units), len(results[1].Findings))
	assert.Equal(t, int64(len(units)), calls.Load(), "resumed scanner must reuse the checkpoint")
}

func TestLatencyRecorderConcurrentUse(t *testing.T) {
	recorder := NewLatencyRecorder(32)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				recorder.Observe(time.Duration(index*100+j) * time.Microsecond)
			}
		}(i)
	}
	wg.Wait()
	stats := recorder.Stats()
	assert.Equal(t, 32, stats.Samples)
	assert.LessOrEqual(t, stats.P99, stats.Max)
}
