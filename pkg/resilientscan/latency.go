package resilientscan

import (
	"sort"
	"sync"
	"time"
)

// LatencyStats is a snapshot of observed scan latencies.
type LatencyStats struct {
	Samples int           `json:"samples"`
	P50     time.Duration `json:"p50"`
	P95     time.Duration `json:"p95"`
	P99     time.Duration `json:"p99"`
	Max     time.Duration `json:"max"`
	Mean    time.Duration `json:"mean"`
}

// Within reports whether the P99 is inside budget. An empty sample set is
// considered within budget.
func (s LatencyStats) Within(budget time.Duration) bool {
	return s.Samples == 0 || s.P99 <= budget
}

// Percentile computes the nearest-rank percentile of samples.
func Percentile(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	if p <= 0 {
		p = 0
	}
	if p > 1 {
		p = 1
	}
	sorted := append([]time.Duration(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(float64(len(sorted))*p+0.999999999) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

// LatencyRecorder keeps a bounded ring of scan durations so a long-running
// server does not grow memory without bound. It is safe for concurrent use.
type LatencyRecorder struct {
	mu       sync.Mutex
	capacity int
	samples  []time.Duration
	next     int
}

// NewLatencyRecorder creates a recorder with the given sample capacity. A
// non-positive capacity selects 2048 samples.
func NewLatencyRecorder(capacity int) *LatencyRecorder {
	if capacity <= 0 {
		capacity = 2048
	}
	return &LatencyRecorder{
		capacity: capacity,
		samples:  make([]time.Duration, 0, capacity),
	}
}

// Observe records one latency.
func (r *LatencyRecorder) Observe(duration time.Duration) {
	if r == nil || duration < 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.samples) < r.capacity {
		r.samples = append(r.samples, duration)
		return
	}
	r.samples[r.next] = duration
	r.next = (r.next + 1) % r.capacity
}

// Stats returns a sorted snapshot of the recorder.
func (r *LatencyRecorder) Stats() LatencyStats {
	if r == nil {
		return LatencyStats{}
	}
	r.mu.Lock()
	samples := append([]time.Duration(nil), r.samples...)
	r.mu.Unlock()
	return StatsFromDurations(samples)
}

// StatsFromDurations computes latency statistics for the given samples.
func StatsFromDurations(samples []time.Duration) LatencyStats {
	if len(samples) == 0 {
		return LatencyStats{}
	}
	stats := LatencyStats{
		Samples: len(samples),
		P50:     Percentile(samples, 0.50),
		P95:     Percentile(samples, 0.95),
		P99:     Percentile(samples, 0.99),
	}
	var sum time.Duration
	for _, sample := range samples {
		if sample > stats.Max {
			stats.Max = sample
		}
		sum += sample
	}
	stats.Mean = sum / time.Duration(len(samples))
	return stats
}
