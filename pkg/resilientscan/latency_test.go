package resilientscan

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPercentile(t *testing.T) {
	samples := []time.Duration{
		1 * time.Millisecond,
		2 * time.Millisecond,
		3 * time.Millisecond,
		4 * time.Millisecond,
		100 * time.Millisecond,
	}
	assert.Equal(t, 3*time.Millisecond, Percentile(samples, 0.50))
	assert.Equal(t, 4*time.Millisecond, Percentile(samples, 0.80))
	assert.Equal(t, 100*time.Millisecond, Percentile(samples, 0.99))
}

func TestLatencyRecorderRingBuffer(t *testing.T) {
	recorder := NewLatencyRecorder(3)
	for i := 1; i <= 5; i++ {
		recorder.Observe(time.Duration(i) * time.Millisecond)
	}
	stats := recorder.Stats()
	assert.Equal(t, 3, stats.Samples)
	assert.Equal(t, 5*time.Millisecond, stats.Max)
	assert.True(t, stats.Within(5*time.Millisecond))
	assert.False(t, stats.Within(4*time.Millisecond))
}
