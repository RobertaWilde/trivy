package resilientscan

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// SoakImage is one image in a repeated-scan scenario.
type SoakImage struct {
	Name     string
	Units    []Unit
	Expected []Finding
}

// SoakOptions controls the deterministic week-long acceptance simulation.
type SoakOptions struct {
	// Duration and Interval define how many rounds are simulated. The default
	// is seven days at one-hour intervals (168 rounds).
	Duration time.Duration
	Interval time.Duration
	// Workers is the scanner concurrency.
	Workers int
	// UnitLatency simulates real scan work without network calls.
	UnitLatency time.Duration
	// InterruptEvery interrupts the first attempt of every Nth run.
	InterruptEvery int
	// FailEvery injects one transient error for units whose stable hash is
	// divisible by this value.
	FailEvery int
	// DropEvery simulates a scanner false negative for units whose stable
	// hash is divisible by this value. It exists so the audit can prove that
	// it detects missed high findings.
	DropEvery int
	// ResumeAttempts is the number of attempts for an interrupted run.
	ResumeAttempts int
	// CheckpointEvery is passed to the scanner.
	CheckpointEvery int
	// LatencySLO is the P99 budget.
	LatencySLO time.Duration
}

func (o SoakOptions) withDefaults() SoakOptions {
	if o.Duration <= 0 {
		o.Duration = 7 * 24 * time.Hour
	}
	if o.Interval <= 0 {
		o.Interval = time.Hour
	}
	if o.InterruptEvery < 0 {
		o.InterruptEvery = 0
	}
	if o.FailEvery < 0 {
		o.FailEvery = 0
	}
	if o.DropEvery < 0 {
		o.DropEvery = 0
	}
	if o.ResumeAttempts <= 0 {
		o.ResumeAttempts = 3
	}
	if o.CheckpointEvery <= 0 {
		o.CheckpointEvery = 1
	}
	if o.LatencySLO <= 0 {
		o.LatencySLO = DefaultLatencySLO
	}
	return o
}

// SoakReport is the evidence produced by RunSoak.
type SoakReport struct {
	Window          time.Duration `json:"window"`
	Interval        time.Duration `json:"interval"`
	Rounds          int           `json:"rounds"`
	Runs            int           `json:"runs"`
	CompleteRuns    int           `json:"complete_runs"`
	InterruptedRuns int           `json:"interrupted_runs"`
	ResumedRuns     int           `json:"resumed_runs"`
	RetriedUnits    int           `json:"retried_units"`
	FailedUnits     int           `json:"failed_units"`
	GateAllowed     int           `json:"gate_allowed"`
	GateBlocked     int           `json:"gate_blocked"`
	FalseAllows     int           `json:"false_allows"`
	MissedHigh      []string      `json:"missed_high,omitempty"`
	ExpectedHigh    int           `json:"expected_high"`
	LatencySLO      time.Duration `json:"latency_slo"`
	Latency         LatencyStats  `json:"latency"`
	SLOViolations   int           `json:"slo_violations"`
}

// OK reports whether the simulation met the safety and latency criteria.
func (r SoakReport) OK() bool {
	return len(r.MissedHigh) == 0 &&
		r.FalseAllows == 0 &&
		r.SLOViolations == 0 &&
		r.CompleteRuns > 0
}

// RunSoak repeatedly scans the supplied images over the configured window,
// injecting interruptions and transient failures. A gate pass is only counted
// as valid when the scan was complete and every expected high finding was
// present.
func RunSoak(ctx context.Context, images []SoakImage, opts SoakOptions) (SoakReport, error) {
	opts = opts.withDefaults()
	if len(images) == 0 {
		return SoakReport{}, fmt.Errorf("%w: no soak images", ErrInvalidConfig)
	}
	rounds := int(opts.Duration / opts.Interval)
	if rounds < 1 {
		rounds = 1
	}
	report := SoakReport{
		Window:     opts.Duration,
		Interval:   opts.Interval,
		Rounds:     rounds,
		LatencySLO: opts.LatencySLO,
	}

	store := NewMemoryStore()
	recorder := NewLatencyRecorder(0)
	cfg := DefaultConfig()
	cfg.Workers = opts.Workers
	cfg.RetryBaseDelay = time.Millisecond
	cfg.RetryMaxDelay = 5 * time.Millisecond
	cfg.CheckpointEvery = opts.CheckpointEvery
	cfg.LatencyRecorder = recorder
	cfg.ScannerVersion = "resilientscan/soak-v1"
	cfg.Now = time.Now
	scanner, err := New(store, cfg)
	if err != nil {
		return SoakReport{}, err
	}

	var (
		mu          sync.Mutex
		failedOnce  = make(map[string]bool)
		durations   []time.Duration
		runSequence int
	)
	runIDs := make(map[string]struct{})

	for cycle := 0; cycle < rounds; cycle++ {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		for _, image := range images {
			runSequence++
			runID := fmt.Sprintf("soak-%04d-%03d", cycle, runSequence%1000)
			if _, ok := runIDs[runID]; ok {
				return report, fmt.Errorf("internal soak error: duplicate run ID %q", runID)
			}
			runIDs[runID] = struct{}{}

			for attempt := 1; attempt <= opts.ResumeAttempts; attempt++ {
				if err := ctx.Err(); err != nil {
					return report, err
				}
				// Only the first attempt is interrupted so the next attempt
				// exercises the real resume path.
				interrupt := opts.InterruptEvery > 0 &&
					runSequence%opts.InterruptEvery == 0 && attempt == 1
				runCtx, cancel := context.WithCancel(ctx)
				var calls atomic.Int64
				var cancelOnce sync.Once
				scan := soakScanFunc(image, opts, runID, failedOnce, &mu, func() {
					cancel()
				}, &calls, &cancelOnce, interrupt)

				started := cfg.Now()
				result, runErr := scanner.Run(runCtx, Request{
					RunID:     runID,
					Signature: image.Name,
					Units:     image.Units,
				}, scan)
				cancel()
				elapsed := cfg.Now().Sub(started)
				durations = append(durations, elapsed)
				report.Runs++
				if elapsed > opts.LatencySLO {
					report.SLOViolations++
				}
				report.RetriedUnits += retriedUnitCount(result)
				report.FailedUnits += len(result.Failed)

				decision := Evaluate(result, DefaultGatePolicy())
				if decision.Allowed {
					report.GateAllowed++
					if !result.Complete || result.Interrupted {
						report.FalseAllows++
					}
				} else {
					report.GateBlocked++
					report.FalseAllows += incompleteAllowed(result, decision)
				}
				if result.Complete {
					report.CompleteRuns++
					report.ExpectedHigh += len(highFindings(image.Expected))
					for _, finding := range missingExpected(image.Expected, result.Findings, SeverityHigh) {
						report.MissedHigh = append(report.MissedHigh, fmt.Sprintf("%s/%s/%s", image.Name, runID, finding))
					}
				}
				switch {
				case runErr == nil:
					attempt = opts.ResumeAttempts
				case errors.Is(runErr, ErrIncomplete):
					attempt = opts.ResumeAttempts
				default:
					report.InterruptedRuns++
					if attempt < opts.ResumeAttempts {
						report.ResumedRuns++
					}
				}
			}
		}
	}

	report.Latency = StatsFromDurations(durations)
	if !report.Latency.Within(opts.LatencySLO) {
		report.SLOViolations++
	}
	sort.Strings(report.MissedHigh)
	return report, nil
}

func soakScanFunc(image SoakImage, opts SoakOptions, runID string, failedOnce map[string]bool,
	mu *sync.Mutex, cancel func(), calls *atomic.Int64, cancelOnce *sync.Once,
	interrupt bool) ScanFunc {
	return func(ctx context.Context, unit Unit) ([]Finding, error) {
		if opts.UnitLatency > 0 {
			timer := time.NewTimer(opts.UnitLatency)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			}
		}
		if interrupt {
			limit := int64(len(image.Units) / 2)
			if limit < 1 {
				limit = 1
			}
			if calls.Add(1) >= limit {
				cancelOnce.Do(cancel)
			}
		}

		if opts.FailEvery > 0 && stableHash(runID+"\x00"+unit.ID)%uint64(opts.FailEvery) == 0 {
			mu.Lock()
			first := !failedOnce[runID+"\x00"+unit.ID]
			if first {
				failedOnce[runID+"\x00"+unit.ID] = true
			}
			mu.Unlock()
			if first {
				return nil, errors.New("injected transient scan failure")
			}
		}

		if opts.DropEvery > 0 && stableHash(unit.ID)%uint64(opts.DropEvery) == 0 {
			return nil, nil
		}
		findings := findingsForUnit(image, unit)
		if len(findings) > 0 && stableHash(unit.ID)%2 == 0 {
			findings = append(findings, findings[0])
		}
		return findings, nil
	}
}

func findingsForUnit(image SoakImage, unit Unit) []Finding {
	var findings []Finding
	for _, finding := range image.Expected {
		if finding.Target == unit.Target {
			findings = append(findings, finding)
		}
	}
	return findings
}

func missingExpected(expected, actual []Finding, min Severity) []string {
	present := make(map[string]struct{}, len(actual))
	for _, finding := range actual {
		present[finding.Key()] = struct{}{}
	}
	var missing []string
	for _, finding := range expected {
		if !finding.Severity.AtLeast(min) {
			continue
		}
		if _, ok := present[finding.Key()]; !ok {
			missing = append(missing, finding.ID)
		}
	}
	return missing
}

func highFindings(findings []Finding) []Finding {
	var high []Finding
	for _, finding := range findings {
		if finding.Severity.AtLeast(SeverityHigh) {
			high = append(high, finding)
		}
	}
	return high
}

func retriedUnitCount(result Result) int {
	count := 0
	for _, attempts := range result.Attempts {
		if attempts > 1 {
			count += attempts - 1
		}
	}
	return count
}

func incompleteAllowed(result Result, decision Decision) int {
	if decision.Allowed && (!result.Complete || result.Interrupted) {
		return 1
	}
	return 0
}

func stableHash(value string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(value))
	return h.Sum64()
}

// DefaultSoakImages builds a deterministic corpus. Every third unit carries a
// HIGH finding and every ninth unit a CRITICAL finding.
func DefaultSoakImages(images, unitsPerImage int) []SoakImage {
	if images <= 0 {
		images = 4
	}
	if unitsPerImage <= 0 {
		unitsPerImage = 12
	}
	out := make([]SoakImage, 0, images)
	for imageIndex := 0; imageIndex < images; imageIndex++ {
		name := fmt.Sprintf("registry.example/app-%02d:latest", imageIndex)
		image := SoakImage{Name: name}
		for unitIndex := 0; unitIndex < unitsPerImage; unitIndex++ {
			unitID := fmt.Sprintf("unit-%02d", unitIndex)
			unit := Unit{
				ID:      unitID,
				Target:  fmt.Sprintf("%s/layer-%02d", name, unitIndex),
				Version: fmt.Sprintf("sha256:%064d", stableHash(name+unitID)%1000000),
			}
			image.Units = append(image.Units, unit)
			switch {
			case unitIndex%9 == 0:
				image.Expected = append(image.Expected, Finding{
					ID:               fmt.Sprintf("CVE-CRITICAL-%02d-%02d", imageIndex, unitIndex),
					PkgName:          fmt.Sprintf("libcritical%d", unitIndex),
					InstalledVersion: "1.0.0",
					FixedVersion:     "1.0.1",
					Target:           unit.Target,
					Severity:         SeverityCritical,
					Title:            "critical vulnerability",
				})
			case unitIndex%3 == 0:
				image.Expected = append(image.Expected, Finding{
					ID:               fmt.Sprintf("CVE-HIGH-%02d-%02d", imageIndex, unitIndex),
					PkgName:          fmt.Sprintf("libhigh%d", unitIndex),
					InstalledVersion: "2.0.0",
					FixedVersion:     "2.1.0",
					Target:           unit.Target,
					Severity:         SeverityHigh,
					Title:            "high vulnerability",
				})
			default:
				image.Expected = append(image.Expected, Finding{
					ID:               fmt.Sprintf("CVE-MEDIUM-%02d-%02d", imageIndex, unitIndex),
					PkgName:          fmt.Sprintf("libmedium%d", unitIndex),
					InstalledVersion: "3.0.0",
					Target:           unit.Target,
					Severity:         SeverityMedium,
					Title:            "medium vulnerability",
				})
			}
		}
		out = append(out, image)
	}
	return out
}
