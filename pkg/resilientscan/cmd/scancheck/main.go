package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/aquasecurity/trivy/pkg/resilientscan"
)

func main() {
	days := flag.Int("days", 7, "simulation window in days")
	interval := flag.Duration("interval", time.Hour, "interval between scan rounds")
	images := flag.Int("images", 4, "number of images per round")
	units := flag.Int("units", 24, "scan units per image")
	workers := flag.Int("workers", 8, "concurrent scan workers")
	unitLatency := flag.Duration("unit-latency", 200*time.Microsecond, "synthetic latency per unit")
	interruptEvery := flag.Int("interrupt-every", 13, "interrupt the first attempt of every Nth run")
	failEvery := flag.Int("fail-every", 7, "inject a transient failure for every Nth unit hash")
	resumeAttempts := flag.Int("resume-attempts", 3, "attempts to resume an interrupted run")
	checkpointEvery := flag.Int("checkpoint-every", 1, "checkpoint after every N unit outcomes")
	latencySLO := flag.Duration("latency-slo", resilientscan.DefaultLatencySLO, "P99 latency budget")
	flag.Parse()

	opts := resilientscan.SoakOptions{
		Duration:        time.Duration(*days) * 24 * time.Hour,
		Interval:        *interval,
		Workers:         *workers,
		UnitLatency:     *unitLatency,
		InterruptEvery:  *interruptEvery,
		FailEvery:       *failEvery,
		ResumeAttempts:  *resumeAttempts,
		CheckpointEvery: *checkpointEvery,
		LatencySLO:      *latencySLO,
	}
	report, err := resilientscan.RunSoak(context.Background(),
		resilientscan.DefaultSoakImages(*images, *units), opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan soak failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("window=%s rounds=%d runs=%d complete=%d interrupted=%d resumed=%d\n",
		report.Window, report.Rounds, report.Runs, report.CompleteRuns,
		report.InterruptedRuns, report.ResumedRuns)
	fmt.Printf("expected_high=%d missed_high=%d false_allows=%d gate_blocked=%d retried_units=%d\n",
		report.ExpectedHigh, len(report.MissedHigh), report.FalseAllows,
		report.GateBlocked, report.RetriedUnits)
	fmt.Printf("p50=%s p95=%s p99=%s max=%s slo=%s slo_violations=%d\n",
		report.Latency.P50, report.Latency.P95, report.Latency.P99,
		report.Latency.Max, report.LatencySLO, report.SLOViolations)

	if !report.OK() {
		for _, missed := range report.MissedHigh {
			fmt.Fprintf(os.Stderr, "missed high finding: %s\n", missed)
		}
		fmt.Fprintln(os.Stderr, "SCAN_CHECK_FAILED")
		os.Exit(1)
	}
	fmt.Println("SCAN_CHECK_OK")
}
