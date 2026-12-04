package merge

import (
	"strconv"
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/set"
	"github.com/aquasecurity/trivy/pkg/types"
)

// mergeMisconfigurations adds the given misconfigurations to the result,
// deduplicating by resource and rule (see misconfigKey).
func mergeMisconfigurations(dst *types.Result, findings []types.DetectedMisconfiguration, source ftypes.FindingSource) {
	if len(findings) == 0 {
		return
	}

	index := make(map[string]int, len(dst.Misconfigurations))
	for i, finding := range dst.Misconfigurations {
		index[misconfigKey(dst.Target, finding)] = i
	}

	for _, finding := range findings {
		finding.Sources = appendSource(finding.Sources, source)

		key := misconfigKey(dst.Target, finding)
		if existingIdx, ok := index[key]; ok {
			dst.Misconfigurations[existingIdx] = mergeMisconfiguration(dst.Misconfigurations[existingIdx], finding)
			continue
		}

		index[key] = len(dst.Misconfigurations)
		dst.Misconfigurations = append(dst.Misconfigurations, finding)
	}
}

// mergeMisconfiguration combines two findings that share the same resource and
// rule. The first finding is kept as the canonical one and any additional
// evidence from the second finding (extra occurrences, layers, traces and
// sources) is attached to it.
func mergeMisconfiguration(existing, incoming types.DetectedMisconfiguration) types.DetectedMisconfiguration {
	existing.Sources = appendSource(existing.Sources, incoming.Sources...)

	// Preserve evidence from both sides. A finding discovered in an image layer
	// carries layer information while the same file scanned on disk may not, so
	// keep a non-empty layer and merge occurrence lists.
	if existing.Layer.Digest == "" && incoming.Layer.Digest != "" {
		existing.Layer = incoming.Layer
	}
	existing.CauseMetadata.Occurrences = mergeOccurrences(
		existing.CauseMetadata.Occurrences, incoming.CauseMetadata.Occurrences)

	if existing.Message == "" {
		existing.Message = incoming.Message
	}
	if existing.Traces == nil && incoming.Traces != nil {
		existing.Traces = incoming.Traces
	}
	return existing
}

func mergeOccurrences(existing, incoming []ftypes.Occurrence) []ftypes.Occurrence {
	seen := set.New[string]()
	for _, occurrence := range existing {
		seen.Append(occurrenceKey(occurrence))
	}
	for _, occurrence := range incoming {
		key := occurrenceKey(occurrence)
		if seen.Contains(key) {
			continue
		}
		seen.Append(key)
		existing = append(existing, occurrence)
	}
	return existing
}

func occurrenceKey(occurrence ftypes.Occurrence) string {
	return strings.Join([]string{
		normalizeTarget(occurrence.Filename),
		occurrence.Resource,
		strconv.Itoa(occurrence.Location.StartLine),
		strconv.Itoa(occurrence.Location.EndLine),
	}, "|")
}

// misconfigKey builds the deduplication key for a misconfiguration.
//
// The key identifies the issue by the affected resource and the rule that
// fired, together with the file and line range so that distinct instances of
// the same rule are not collapsed. Rule aliases (AVD ID vs. provider-specific
// ID such as CKV-/DKS-) are normalized through ruleKey.
func misconfigKey(target string, m types.DetectedMisconfiguration) string {
	cause := m.CauseMetadata

	resource := strings.TrimSpace(cause.Resource)
	if resource == "" {
		// Some scanners only report the file, without a resource address.
		// Fall back to the file path so identical findings still match.
		resource = normalizeTarget(target)
	}

	// Anchor the key on the scanned result target. Occurrence filenames may
	// differ between a filesystem scan and an image scan (e.g. a build-context
	// prefix inside the image layer), so using them here would prevent the
	// same issue from matching. Occurrences are preserved as evidence instead.
	location := normalizeTarget(target)
	return strings.Join([]string{
		location,
		resource,
		ruleKey(m.ID, m.AVDID),
		strconv.Itoa(cause.StartLine),
		strconv.Itoa(cause.EndLine),
		string(m.Status),
	}, "|")
}

// ruleKey returns the first non-empty rule identifier. Both the config and
// image scanners populate the same ID for a given rule, so a missing ID in an
// older report format falls back to the deprecated AVDID field.
func ruleKey(ids ...string) string {
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			return id
		}
	}
	return ""
}
