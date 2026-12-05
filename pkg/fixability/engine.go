package fixability

import (
	"fmt"
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// parsedConstraint is a constraint whose raw expression has already been
// validated for its ecosystem; only candidate versions need parsing at check
// time.
type parsedConstraint struct {
	raw string
}

// Engine derives the feasibility of fixed versions against the constraints
// recorded in lock/manifest files.
//
// Parsed constraints are cached per ecosystem so that large reports (e.g. 10k
// findings sharing the same manifest pins) do not pay the parsing cost
// repeatedly.
type Engine struct {
	matchers map[ftypes.LangType]versionMatcher

	// cache maps ecosystem -> raw constraint expression -> parse result.
	// A non-nil err means the expression is malformed for the ecosystem.
	cache map[ftypes.LangType]map[string]error
}

// NewEngine returns a ready-to-use feasibility engine.
func NewEngine() *Engine {
	return &Engine{
		matchers: map[ftypes.LangType]versionMatcher{},
		cache:    map[ftypes.LangType]map[string]error{},
	}
}

func (e *Engine) matcher(ecosystem ftypes.LangType) versionMatcher {
	if m, ok := e.matchers[ecosystem]; ok {
		return m
	}
	m := matcherFor(ecosystem)
	e.matchers[ecosystem] = m
	return m
}

// parseConstraint validates raw for the ecosystem, caching the result. The
// probe version is always well-formed, so an error can only come from the
// constraint expression itself.
func (e *Engine) parseConstraint(ecosystem ftypes.LangType, raw string) error {
	bucket, ok := e.cache[ecosystem]
	if !ok {
		bucket = map[string]error{}
		e.cache[ecosystem] = bucket
	}
	if err, seen := bucket[raw]; seen {
		return err
	}

	_, err := e.matcher(ecosystem).matches(probeVersion, raw)
	bucket[raw] = err
	return err
}

// probeVersion is a syntactically valid version for every supported ecosystem,
// used to tell malformed constraints apart from malformed candidates.
const probeVersion = "0.0.1"

// normalizeConstraints de-duplicates constraints while preserving order.
func normalizeConstraints(in []Constraint) []Constraint {
	seen := map[string]struct{}{}
	out := make([]Constraint, 0, len(in))
	for _, c := range in {
		key := c.Source + "\x00" + c.Raw
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, c)
	}
	return out
}

// Derive computes the feasibility result for a single finding.
func (e *Engine) Derive(f Finding) Result {
	constraints := normalizeConstraints(f.Constraints)

	result := Result{
		VulnerabilityID:  f.VulnerabilityID,
		PkgName:          f.PkgName,
		InstalledVersion: f.InstalledVersion,
		Constraints:      constraints,
		Candidates:       make([]CandidateEvaluation, 0, len(f.CandidateFixedVersions)),
	}

	// Boundary: no fixed version provided by the advisory.
	if len(f.CandidateFixedVersions) == 0 {
		result.Status = StatusNoFix
		result.Reason = ReasonNoFixedVersion
		result.Message = "advisory provides no fixed version"
		return result
	}

	// Without constraints the upgrade range is unknown; the advisory fix is
	// reported but feasibility cannot be derived.
	if len(constraints) == 0 {
		result.Status = StatusUnknown
		result.Reason = ReasonNoConstraints
		result.Message = "no manifest/lock-file constraints available; feasibility cannot be derived"
		for _, v := range f.CandidateFixedVersions {
			result.Candidates = append(result.Candidates, CandidateEvaluation{Version: v})
		}
		return result
	}

	// Parse every constraint once. A malformed expression makes the whole set
	// unsatisfiable, i.e. contradictory for this ecosystem.
	parsed := make([]parsedConstraint, 0, len(constraints))
	for _, c := range constraints {
		if err := e.parseConstraint(f.Ecosystem, c.Raw); err != nil {
			result.Status = StatusContradiction
			result.Reason = ReasonContradictory
			result.Message = fmt.Sprintf("constraint %q cannot be parsed for this ecosystem: %s", c.Raw, err)
			for _, v := range f.CandidateFixedVersions {
				result.Candidates = append(result.Candidates, CandidateEvaluation{Version: v})
			}
			return result
		}
		parsed = append(parsed, parsedConstraint{raw: c.Raw})
	}

	// Boundary: contradictory intersection. Even if every individual expression
	// parses, the AND of them may reject every version (e.g. ">=2.0.0,<2.0.0").
	if unsatisfiable, detail := e.unsatisfiable(f.Ecosystem, parsed); unsatisfiable {
		result.Status = StatusContradiction
		result.Reason = ReasonContradictory
		result.Message = fmt.Sprintf("constraints %s contradict each other: %s", joinRaw(parsed), detail)
		for _, v := range f.CandidateFixedVersions {
			result.Candidates = append(result.Candidates, CandidateEvaluation{Version: v})
		}
		return result
	}

	anyCandidateParseError := false
	for _, candidate := range f.CandidateFixedVersions {
		evaluation := CandidateEvaluation{Version: candidate}

		satisfied, err := e.satisfiesAll(f.Ecosystem, candidate, parsed)
		switch {
		case err != nil:
			// Constraints were pre-parsed, so the error must come from the
			// candidate version itself.
			evaluation.ParseError = err.Error()
			anyCandidateParseError = true
		case satisfied:
			evaluation.Feasible = true
			result.FeasibleVersions = append(result.FeasibleVersions, candidate)
		default:
			evaluation.ViolatedConstraints = violatingConstraints(f.Ecosystem, candidate, constraints, parsed)
		}

		result.Candidates = append(result.Candidates, evaluation)
	}

	switch {
	case len(result.FeasibleVersions) > 0:
		result.Status = StatusFixable
		result.Reason = ReasonCandidateSatisfied
		result.Message = fmt.Sprintf("upgrade to %s satisfies all constraints",
			strings.Join(result.FeasibleVersions, ", "))
	case anyCandidateParseError:
		result.Status = StatusUnknown
		result.Reason = ReasonUnparseableCandidate
		result.Message = "no candidate fixed version could be parsed for this ecosystem"
	default:
		// Boundary: every fixed version falls outside the allowed range.
		result.Status = StatusUnfixable
		result.Reason = ReasonCandidateOutOfRange
		result.Message = fmt.Sprintf("all fixed versions (%s) are outside the constraint range",
			strings.Join(f.CandidateFixedVersions, ", "))
	}

	return result
}

// satisfiesAll reports whether version satisfies every parsed constraint.
func (e *Engine) satisfiesAll(ecosystem ftypes.LangType, version string, parsed []parsedConstraint) (bool, error) {
	matcher := e.matcher(ecosystem)
	for _, c := range parsed {
		matched, err := matcher.matches(version, c.raw)
		if err != nil {
			return false, err
		}
		if !matched {
			return false, nil
		}
	}
	return true, nil
}

// violatingConstraints returns the constraints that reject candidate, keeping
// the original source information for the report.
func violatingConstraints(ecosystem ftypes.LangType, candidate string, original []Constraint, parsed []parsedConstraint) []Constraint {
	matcher := matcherFor(ecosystem)
	var violated []Constraint
	for i, c := range parsed {
		matched, err := matcher.matches(candidate, c.raw)
		if err == nil && !matched {
			violated = append(violated, original[i])
		}
	}
	return violated
}

func joinRaw(parsed []parsedConstraint) string {
	raws := make([]string, 0, len(parsed))
	for _, c := range parsed {
		raws = append(raws, c.raw)
	}
	return strings.Join(raws, ", ")
}

// DeriveMany runs Derive over every finding and returns results in order.
func (e *Engine) DeriveMany(findings []Finding) []Result {
	results := make([]Result, len(findings))
	for i, f := range findings {
		results[i] = e.Derive(f)
	}
	return results
}
