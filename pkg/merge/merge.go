// Package merge combines multiple Trivy JSON reports into a single report.
//
// It is designed for the common workflow where a project is scanned twice -
// once with a configuration scan (`trivy config`) and once with an image scan
// (`trivy image`) - and the same issue is therefore reported twice. Findings
// are merged and deduplicated by resource and rule, so every issue is counted
// exactly once while the evidence from every contributing scan is preserved.
package merge

import (
	"path"
	"slices"
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/set"
	"github.com/aquasecurity/trivy/pkg/types"
)

// Merge combines the given reports into a single report.
//
// The reports are processed in the order they are passed in. The report
// metadata (artifact information, etc.) is taken from the first report; only
// the findings are merged across reports.
//
// Findings are deduplicated by a deterministic key derived from the resource
// they affect and the rule that fired. When the same finding is present in
// several reports it is kept once and every contributing scan is recorded in
// its Sources field, so evidence from both sides is retained.
func Merge(reports []types.Report) types.Report {
	if len(reports) == 0 {
		return types.Report{}
	}

	merged := reports[0]
	merged.Results = nil

	// resultKey groups results that describe the same scan target
	// (target + class + type). Findings from all matching results are combined.
	groups := make(map[resultKey]*types.Result)
	var order []resultKey

	for _, report := range reports {
		source := ftypes.FindingSource{
			ArtifactName: report.ArtifactName,
			ArtifactType: report.ArtifactType,
		}
		for _, result := range report.Results {
			key := resultKey{
				target: normalizeTarget(result.Target),
				class:  result.Class,
				typ:    result.Type,
			}
			source.Target = result.Target

			group, ok := groups[key]
			if !ok {
				group = &types.Result{
					Target: result.Target,
					Class:  result.Class,
					Type:   result.Type,
				}
				groups[key] = group
				order = append(order, key)
			}
			mergeResult(group, result, source)
		}
	}

	for _, key := range order {
		group := groups[key]
		finalizeResult(group)
		merged.Results = append(merged.Results, *group)
	}

	return merged
}

type resultKey struct {
	target string
	class  types.ResultClass
	typ    ftypes.TargetType
}

// normalizeTarget canonicalizes result targets so that the same file scanned
// through different entry points (e.g. "./Dockerfile" and "Dockerfile", or an
// absolute and a relative path) maps to a single merged result.
func normalizeTarget(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	cleaned := path.Clean(target)
	cleaned = strings.TrimPrefix(cleaned, "./")
	return cleaned
}

func mergeResult(dst *types.Result, src types.Result, source ftypes.FindingSource) {
	mergeMisconfigurations(dst, src.Misconfigurations, source)
	mergeVulnerabilities(dst, src.Vulnerabilities, source)
	mergeSecrets(dst, src.Secrets, source)
	mergeLicenses(dst, src.Licenses, source)

	dst.CryptoAssets = append(dst.CryptoAssets, src.CryptoAssets...)
	dst.CryptoFindings = append(dst.CryptoFindings, src.CryptoFindings...)
	dst.CustomResources = append(dst.CustomResources, src.CustomResources...)
	dst.Packages = append(dst.Packages, src.Packages...)
	dst.ModifiedFindings = append(dst.ModifiedFindings, src.ModifiedFindings...)
}

// finalizeResult removes remaining duplicates in fields that are only appended
// and rebuilds the misconfiguration summary so that every issue is counted once.
func finalizeResult(r *types.Result) {
	r.Packages = uniquePackages(r.Packages)
	r.CryptoAssets = uniqueBy(r.CryptoAssets, cryptoAssetKey)
	r.CryptoFindings = uniqueBy(r.CryptoFindings, cryptoFindingKey)
	r.CustomResources = uniqueBy(r.CustomResources, customResourceKey)

	if len(r.Misconfigurations) > 0 {
		summary := types.MisconfSummary{}
		for _, m := range r.Misconfigurations {
			switch m.Status {
			case types.MisconfStatusFailure:
				summary.Failures++
			case types.MisconfStatusPassed:
				summary.Successes++
			}
		}
		if !summary.Empty() {
			r.MisconfSummary = &summary
		}
	}

	if r.IsEmpty() {
		r.MisconfSummary = nil
	}
}

func appendSource(sources []ftypes.FindingSource, newSources ...ftypes.FindingSource) []ftypes.FindingSource {
	for _, source := range newSources {
		if !slices.Contains(sources, source) {
			sources = append(sources, source)
		}
	}
	return sources
}

func uniquePackages(pkgs []ftypes.Package) []ftypes.Package {
	seen := set.New[string]()
	var unique []ftypes.Package
	for _, pkg := range pkgs {
		key := pkg.Identifier.UID
		if key == "" {
			key = pkg.ID + pkg.FilePath
		}
		if seen.Contains(key) {
			continue
		}
		seen.Append(key)
		unique = append(unique, pkg)
	}
	return unique
}

func uniqueBy[T any](items []T, keyFunc func(T) string) []T {
	seen := set.New[string]()
	var unique []T
	for _, item := range items {
		key := keyFunc(item)
		if seen.Contains(key) {
			continue
		}
		seen.Append(key)
		unique = append(unique, item)
	}
	return unique
}

func cryptoAssetKey(asset ftypes.CryptoAsset) string {
	return path.Join(asset.FilePath, string(asset.Kind), asset.AssetID, asset.Name)
}

func cryptoFindingKey(finding types.CryptoFinding) string {
	return finding.AssetID + "|" + finding.RuleID
}

func customResourceKey(resource ftypes.CustomResource) string {
	return path.Join(resource.FilePath, resource.Type)
}
