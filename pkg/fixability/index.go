package fixability

import (
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

// IndexFromApplications builds a ConstraintIndex from analyzed applications,
// using the manifest constraints attached to each package.
func IndexFromApplications(apps []ftypes.Application) ConstraintIndex {
	index := ConstraintIndex{}
	for _, app := range apps {
		for _, pkg := range app.Packages {
			for _, c := range pkg.Constraints {
				index.Add(app.Type, pkg.Name, c.Source, c.Raw)
			}
		}
	}
	return index
}

// IndexFromReport builds a ConstraintIndex from the packages already carried in
// report results (each result targets one ecosystem). It covers reports loaded
// from JSON/SBOM where the original Application list is no longer available.
func IndexFromReport(report types.Report) ConstraintIndex {
	index := ConstraintIndex{}
	for _, result := range report.Results {
		for _, pkg := range result.Packages {
			for _, c := range pkg.Constraints {
				index.Add(result.Type, pkg.Name, c.Source, c.Raw)
			}
		}
	}
	return index
}
