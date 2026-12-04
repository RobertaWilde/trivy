// Package merge implements the `trivy merge` command, which combines several
// Trivy JSON reports (for example a configuration scan report and an image
// scan report of the same project) into one deduplicated report.
package merge

import (
	"context"
	"encoding/json"
	"os"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/merge"
	"github.com/aquasecurity/trivy/pkg/report"
	"github.com/aquasecurity/trivy/pkg/types"
)

// Run reads the input JSON reports, merges them and writes the merged report
// using the configured output format.
func Run(ctx context.Context, opts flag.Options) error {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	if len(opts.MergeOptions.Inputs) < 2 {
		return xerrors.New("at least two JSON report files must be specified")
	}

	reports := make([]types.Report, 0, len(opts.MergeOptions.Inputs))
	for _, filePath := range opts.MergeOptions.Inputs {
		r, err := loadReport(filePath)
		if err != nil {
			return err
		}
		reports = append(reports, r)
		log.InfoContext(ctx, "Loaded report",
			log.String("file", filePath),
			log.String("artifact", r.ArtifactName))
	}

	merged := merge.Merge(reports)

	before := countFindings(reports)
	after := countReportFindings(merged)
	log.InfoContext(ctx, "Reports merged",
		log.Int("input_findings", before),
		log.Int("merged_findings", after),
		log.Int("duplicates_removed", before-after))

	if err := report.Write(ctx, merged, opts); err != nil {
		return xerrors.Errorf("unable to write merged report: %w", err)
	}
	return nil
}

func loadReport(filePath string) (types.Report, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return types.Report{}, xerrors.Errorf("file open error (%s): %w", filePath, err)
	}
	defer f.Close()

	var r types.Report
	if err = json.NewDecoder(f).Decode(&r); err != nil {
		return types.Report{}, xerrors.Errorf("json decode error (%s): %w", filePath, err)
	}
	if r.ArtifactName == "" && r.ArtifactType == "" {
		return types.Report{}, xerrors.Errorf("report %s is not a supported Trivy JSON report", filePath)
	}
	return r, nil
}

// countFindings returns the total number of findings across the given reports.
func countFindings(reports []types.Report) int {
	total := 0
	for _, r := range reports {
		total += countReportFindings(r)
	}
	return total
}

func countReportFindings(r types.Report) int {
	total := 0
	for _, result := range r.Results {
		total += len(result.Misconfigurations) +
			len(result.Vulnerabilities) +
			len(result.Secrets) +
			len(result.Licenses) +
			len(result.CryptoFindings)
	}
	return total
}
