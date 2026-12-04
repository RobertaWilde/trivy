package merge

import (
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

// mergeLicenses adds the given license findings to the result, deduplicating
// by license name and the package or file it belongs to.
func mergeLicenses(dst *types.Result, findings []types.DetectedLicense, source ftypes.FindingSource) {
	if len(findings) == 0 {
		return
	}

	index := make(map[string]int, len(dst.Licenses))
	for i, finding := range dst.Licenses {
		index[licenseKey(dst.Target, finding)] = i
	}

	for _, finding := range findings {
		finding.Sources = appendSource(finding.Sources, source)

		key := licenseKey(dst.Target, finding)
		if existingIdx, ok := index[key]; ok {
			dst.Licenses[existingIdx].Sources =
				appendSource(dst.Licenses[existingIdx].Sources, finding.Sources...)
			continue
		}

		index[key] = len(dst.Licenses)
		dst.Licenses = append(dst.Licenses, finding)
	}
}

// licenseKey identifies a license finding by its name and either the package
// or file carrying the license.
func licenseKey(target string, l types.DetectedLicense) string {
	switch {
	case l.FilePath != "":
		return normalizeTarget(l.FilePath) + "|" + l.Name
	case l.PkgName != "":
		return strings.Join([]string{normalizeTarget(target), "pkg", l.PkgName, l.Name}, "|")
	default:
		return normalizeTarget(target) + "|" + l.Name
	}
}
