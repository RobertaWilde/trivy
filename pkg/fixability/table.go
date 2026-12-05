package fixability

import (
	"fmt"
	"io"
	"strings"
)

// Table headers mandated for every feasibility report.
const (
	HeaderFinding     = "发现"
	HeaderCandidates  = "候选修复版本"
	HeaderConstraints = "约束"
	HeaderFeasibility = "可行性"
)

// Table renders the "发现-候选修复版本-约束-可行性" view of feasibility
// results. Rows are computed before rendering; the renderer never performs
// derivation itself.
type Table struct {
	rows []Row
}

// NewTable converts already-computed results into table rows.
func NewTable(results []Result) *Table {
	rows := make([]Row, 0, len(results))
	for _, r := range results {
		rows = append(rows, toRow(r))
	}
	return &Table{rows: rows}
}

// Rows returns the computed rows, e.g. for JSON/template reports.
func (t *Table) Rows() []Row {
	return t.rows
}

func toRow(r Result) Row {
	candidates := make([]string, 0, len(r.Candidates))
	for _, c := range r.Candidates {
		if c.Feasible {
			candidates = append(candidates, c.Version+" ✓")
		} else if c.ParseError != "" {
			candidates = append(candidates, c.Version+" (unparseable)")
		} else {
			candidates = append(candidates, c.Version+" ✗")
		}
	}

	constraints := make([]string, 0, len(r.Constraints))
	for _, c := range r.Constraints {
		if c.Source != "" {
			constraints = append(constraints, fmt.Sprintf("%s [%s]", c.Raw, c.Source))
		} else {
			constraints = append(constraints, c.Raw)
		}
	}

	return Row{
		Finding:        fmt.Sprintf("%s (%s %s)", r.VulnerabilityID, r.PkgName, r.InstalledVersion),
		CandidateFixes: strings.Join(candidates, ", "),
		Constraints:    strings.Join(constraints, ", "),
		Feasibility:    r.Status,
		FeasibleFixes:  strings.Join(r.FeasibleVersions, ", "),
		Reason:         r.Reason,
		Message:        r.Message,
	}
}

// Render writes a plain-text, pipe-delimited table to w.
func (t *Table) Render(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "%s | %s | %s | %s\n",
		HeaderFinding, HeaderCandidates, HeaderConstraints, HeaderFeasibility); err != nil {
		return err
	}
	for _, row := range t.rows {
		if _, err := fmt.Fprintf(w, "%s | %s | %s | %s\n",
			row.Finding, row.CandidateFixes, row.Constraints, row.Feasibility); err != nil {
			return err
		}
	}
	return nil
}

// String renders the table for tests and logs.
func (t *Table) String() string {
	var sb strings.Builder
	_ = t.Render(&sb)
	return sb.String()
}
