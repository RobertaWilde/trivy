package resilientscan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

const defaultScannerVersion = "resilientscan/v1"

// Config controls retry, concurrency, checkpointing, and latency recording.
type Config struct {
	// Workers is the maximum number of units scanned concurrently.
	Workers int
	// MaxAttempts is the per-unit attempt budget within one Run call.
	MaxAttempts int
	// RetryBaseDelay and RetryMaxDelay control exponential backoff.
	RetryBaseDelay time.Duration
	RetryMaxDelay  time.Duration
	// CheckpointEvery writes a checkpoint after this many terminal outcomes.
	// One is the safest setting and the default.
	CheckpointEvery int
	// ScannerVersion participates in the checkpoint fingerprint.
	ScannerVersion string
	// LatencySLO is the P99 budget reported by Result.Latency.Within.
	LatencySLO time.Duration
	// LatencyRecorder records each scanned attempt and can be shared by
	// multiple Scanner instances for a global P99 view.
	LatencyRecorder *LatencyRecorder
	// Now is injectable for deterministic tests.
	Now func() time.Time
}

// DefaultConfig returns the production defaults.
func DefaultConfig() Config {
	return Config{
		Workers:         8,
		MaxAttempts:     3,
		RetryBaseDelay:  200 * time.Millisecond,
		RetryMaxDelay:   2 * time.Second,
		CheckpointEvery: 1,
		ScannerVersion:  defaultScannerVersion,
		LatencySLO:      DefaultLatencySLO,
	}
}

func (c Config) withDefaults() (Config, error) {
	defaults := DefaultConfig()
	if c.Workers == 0 {
		c.Workers = defaults.Workers
	}
	if c.MaxAttempts == 0 {
		c.MaxAttempts = defaults.MaxAttempts
	}
	if c.RetryBaseDelay == 0 {
		c.RetryBaseDelay = defaults.RetryBaseDelay
	}
	if c.RetryMaxDelay == 0 {
		c.RetryMaxDelay = defaults.RetryMaxDelay
	}
	if c.CheckpointEvery == 0 {
		c.CheckpointEvery = defaults.CheckpointEvery
	}
	if c.ScannerVersion == "" {
		c.ScannerVersion = defaults.ScannerVersion
	}
	if c.LatencySLO == 0 {
		c.LatencySLO = defaults.LatencySLO
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	switch {
	case c.Workers < 1:
		return Config{}, fmt.Errorf("%w: workers must be positive", ErrInvalidConfig)
	case c.MaxAttempts < 1:
		return Config{}, fmt.Errorf("%w: max attempts must be positive", ErrInvalidConfig)
	case c.RetryBaseDelay < 0 || c.RetryMaxDelay < 0:
		return Config{}, fmt.Errorf("%w: retry delays must not be negative", ErrInvalidConfig)
	case c.RetryMaxDelay < c.RetryBaseDelay:
		return Config{}, fmt.Errorf("%w: max retry delay must be >= base delay", ErrInvalidConfig)
	case c.CheckpointEvery < 1:
		return Config{}, fmt.Errorf("%w: checkpoint interval must be positive", ErrInvalidConfig)
	case c.LatencySLO < 0:
		return Config{}, fmt.Errorf("%w: latency SLO must not be negative", ErrInvalidConfig)
	}
	return c, nil
}

// Scanner executes checkpointed scans.
type Scanner struct {
	store   Store
	cfg     Config
	latency *LatencyRecorder
	runs    keyedMutex
}

// New creates a Scanner. A zero Config uses DefaultConfig.
func New(store Store, cfg Config) (*Scanner, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidConfig)
	}
	normalized, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	recorder := normalized.LatencyRecorder
	if recorder == nil {
		recorder = NewLatencyRecorder(2048)
	}
	return &Scanner{
		store:   store,
		cfg:     normalized,
		latency: recorder,
	}, nil
}

// Config returns the normalized scanner configuration.
func (s *Scanner) Config() Config {
	return s.cfg
}

// RunUnits is a convenience wrapper around Run.
func (s *Scanner) RunUnits(ctx context.Context, runID string, units []Unit, scan ScanFunc) (Result, error) {
	return s.Run(ctx, Request{RunID: runID, Units: units}, scan)
}

// Run executes or resumes a scan.
//
// The returned Result is always populated when a checkpoint could be read or
// created. A non-nil error means the caller must not treat the scan as clean:
// it can be interrupted, incomplete after retries, or unable to persist its
// checkpoint. A complete run returns a nil error.
func (s *Scanner) Run(ctx context.Context, req Request, scan ScanFunc) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if scan == nil {
		return Result{RunID: req.RunID}, fmt.Errorf("%w: nil scan function", ErrInvalidConfig)
	}
	if err := ValidateRunID(req.RunID); err != nil {
		return Result{RunID: req.RunID}, err
	}
	units, err := NormalizeUnits(req.Units)
	if err != nil {
		return Result{RunID: req.RunID}, err
	}
	fingerprint, err := Fingerprint(s.signature(req.Signature), units)
	if err != nil {
		return Result{RunID: req.RunID}, err
	}

	unlockStore := func() {}
	if locker, ok := s.store.(RunLocker); ok {
		unlockStore = locker.LockRun(req.RunID)
	}
	defer unlockStore()
	unlockScanner := s.runs.Lock(req.RunID)
	defer unlockScanner()

	storeCtx := context.WithoutCancel(ctx)
	state, err := s.store.Load(storeCtx, req.RunID)
	switch {
	case errors.Is(err, ErrNotFound):
		state = NewState(req.RunID, fingerprint, units, s.cfg.Now())
		if err := s.save(storeCtx, state); err != nil {
			return resultFromState(state, false, 0, s.latency.Stats()), err
		}
	case err != nil:
		return Result{RunID: req.RunID}, fmt.Errorf("load checkpoint %q: %w", req.RunID, err)
	case state.Version != StateVersion:
		return Result{RunID: req.RunID},
			fmt.Errorf("%w: checkpoint version %d", ErrSpecMismatch, state.Version)
	case state.RunID != req.RunID || state.Fingerprint != fingerprint:
		return Result{RunID: req.RunID},
			fmt.Errorf("%w: run %q", ErrSpecMismatch, req.RunID)
	}

	if state.Complete {
		return resultFromState(state, false, 0, s.latency.Stats()), nil
	}
	if state.RefreshComplete(s.cfg.Now()) {
		if err := s.save(context.WithoutCancel(ctx), state); err != nil {
			return resultFromState(state, false, 0, s.latency.Stats()), err
		}
		return resultFromState(state, false, 0, s.latency.Stats()), nil
	}

	return s.execute(ctx, state, state.Unfinished(), scan)
}

func (s *Scanner) signature(requested string) string {
	if requested == "" {
		return s.cfg.ScannerVersion
	}
	return s.cfg.ScannerVersion + "/" + requested
}

func (s *Scanner) execute(ctx context.Context, state *State, pending []Unit, scan ScanFunc) (Result, error) {
	started := s.cfg.Now()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan Unit)
	outcomes := make(chan unitOutcome, len(pending))
	workers := min(s.cfg.Workers, len(pending))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for unit := range jobs {
				if runCtx.Err() != nil {
					return
				}
				outcomes <- s.scanUnit(runCtx, unit, scan)
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, unit := range pending {
			select {
			case jobs <- unit:
			case <-runCtx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(outcomes)
	}()

	var saveErr error
	unsaved := 0
	for outcome := range outcomes {
		if outcome.duration > 0 {
			s.latency.Observe(outcome.duration)
		}
		if outcome.canceled {
			continue
		}
		now := s.cfg.Now()
		unitState := state.Units[outcome.unit.ID]
		unitState.Attempts += outcome.attempts
		unitState.UpdatedAt = now
		if outcome.err == nil {
			unitState.Status = UnitCompleted
			unitState.Findings = append([]Finding(nil), outcome.findings...)
			unitState.Retryable = false
			unitState.LastError = ""
		} else {
			unitState.Status = UnitFailed
			unitState.Retryable = !IsPermanent(outcome.err)
			unitState.LastError = outcome.err.Error()
		}
		state.Units[outcome.unit.ID] = unitState
		state.RefreshComplete(now)
		unsaved++

		if saveErr == nil && unsaved >= s.cfg.CheckpointEvery {
			if err := s.save(context.WithoutCancel(ctx), state); err != nil {
				saveErr = err
				cancel()
			} else {
				unsaved = 0
			}
		}
	}

	complete := state.RefreshComplete(s.cfg.Now())
	interrupted := ctx.Err() != nil && !complete
	if saveErr == nil {
		saveErr = s.save(context.WithoutCancel(ctx), state)
	}
	duration := s.cfg.Now().Sub(started)
	result := resultFromState(state, interrupted, duration, s.latency.Stats())

	switch {
	case saveErr != nil:
		result.Complete = false
		return result, fmt.Errorf("save checkpoint %q: %w", state.RunID, saveErr)
	case interrupted:
		return result, fmt.Errorf("scan %q interrupted: %w", state.RunID, ctx.Err())
	case !result.Complete:
		return result, &IncompleteError{Pending: result.Pending, Failures: result.Failed}
	default:
		return result, nil
	}
}

type unitOutcome struct {
	unit     Unit
	findings []Finding
	err      error
	attempts int
	duration time.Duration
	canceled bool
}

func (s *Scanner) scanUnit(ctx context.Context, unit Unit, scan ScanFunc) unitOutcome {
	if err := ctx.Err(); err != nil {
		return unitOutcome{unit: unit, canceled: true}
	}
	var lastErr error
	attempts := 0
	for attempt := 1; attempt <= s.cfg.MaxAttempts; attempt++ {
		attempts = attempt
		started := s.cfg.Now()
		findings, err := scan(ctx, unit)
		duration := s.cfg.Now().Sub(started)
		if err == nil {
			return unitOutcome{
				unit:     unit,
				findings: MergeFindings(findings),
				attempts: attempt,
				duration: duration,
			}
		}
		if ctx.Err() != nil {
			return unitOutcome{unit: unit, canceled: true}
		}
		lastErr = err
		if IsPermanent(err) || attempt == s.cfg.MaxAttempts {
			break
		}
		if err := sleepContext(ctx, s.backoff(attempt)); err != nil {
			return unitOutcome{unit: unit, canceled: true}
		}
	}
	return unitOutcome{
		unit:     unit,
		err:      lastErr,
		attempts: attempts,
	}
}

func (s *Scanner) backoff(attempt int) time.Duration {
	delay := s.cfg.RetryBaseDelay
	for i := 1; i < attempt; i++ {
		if delay > s.cfg.RetryMaxDelay/2 {
			return s.cfg.RetryMaxDelay
		}
		delay *= 2
	}
	if delay > s.cfg.RetryMaxDelay {
		return s.cfg.RetryMaxDelay
	}
	return delay
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Scanner) save(ctx context.Context, state *State) error {
	if state == nil {
		return fmt.Errorf("%w: nil state", ErrInvalidConfig)
	}
	return s.store.Save(ctx, state.Clone())
}

func resultFromState(state *State, interrupted bool, duration time.Duration, latency LatencyStats) Result {
	result := Result{
		RunID:       state.RunID,
		Interrupted: interrupted,
		Complete:    state.Complete,
		Duration:    duration,
		Latency:     latency,
		Attempts:    make(map[string]int, len(state.Units)),
	}
	var findings []Finding
	for _, id := range state.Order {
		unit, ok := state.Units[id]
		if !ok {
			result.Pending = append(result.Pending, id)
			continue
		}
		result.Attempts[id] = unit.Attempts
		switch unit.Status {
		case UnitCompleted:
			result.Completed = append(result.Completed, id)
			findings = append(findings, unit.Findings...)
		case UnitFailed:
			result.Failed = append(result.Failed, Failure{
				UnitID:    id,
				Attempts:  unit.Attempts,
				Retryable: unit.Retryable,
				Error:     unit.LastError,
			})
		default:
			result.Pending = append(result.Pending, id)
		}
	}
	sort.Strings(result.Pending)
	sort.Slice(result.Failed, func(i, j int) bool {
		return result.Failed[i].UnitID < result.Failed[j].UnitID
	})
	result.Findings = MergeFindings(findings)
	result.Complete = len(result.Pending) == 0 && len(result.Failed) == 0 && state.Complete
	return result
}
