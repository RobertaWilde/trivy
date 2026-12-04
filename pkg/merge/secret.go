package merge

import (
	"strconv"
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

// mergeSecrets adds the given secrets to the result, deduplicating by rule and
// location within the target file.
func mergeSecrets(dst *types.Result, findings []types.DetectedSecret, source ftypes.FindingSource) {
	if len(findings) == 0 {
		return
	}

	index := make(map[string]int, len(dst.Secrets))
	for i, finding := range dst.Secrets {
		index[secretKey(dst.Target, finding)] = i
	}

	for _, finding := range findings {
		finding.Sources = appendSource(finding.Sources, source)

		key := secretKey(dst.Target, finding)
		if existingIdx, ok := index[key]; ok {
			dst.Secrets[existingIdx].Sources =
				appendSource(dst.Secrets[existingIdx].Sources, finding.Sources...)
			continue
		}

		index[key] = len(dst.Secrets)
		dst.Secrets = append(dst.Secrets, finding)
	}
}

// secretKey identifies a secret finding by the rule, file and line range.
func secretKey(target string, s types.DetectedSecret) string {
	return strings.Join([]string{
		normalizeTarget(target),
		s.RuleID,
		s.Match,
		strconv.Itoa(s.StartLine),
		strconv.Itoa(s.EndLine),
	}, "|")
}
