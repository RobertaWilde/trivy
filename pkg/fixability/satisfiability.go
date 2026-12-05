package fixability

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// bound is one inclusive/exclusive numeric boundary extracted from a
// constraint. Only simple comparator-style constraints are normalized this way;
// range operators (^, ~, ~>) are expanded into the same bound form.
type bound struct {
	version   string
	inclusive bool
	operator  string
	raw       string
}

var (
	// numericHead extracts the leading dotted-numeric core of a version, e.g.
	// "1.2.3-rc1" -> "1.2.3".
	numericHead = regexp.MustCompile(`^\d+(\.\d+)*`)
	// comparatorRe matches leading constraint operators.
	comparatorRe = regexp.MustCompile(`^(>=|<=|!=|>|<|=|==|\^|~>|~)?\s*(.+)$`)
)

// unsatisfiable decides whether the AND intersection of parsed constraints can
// be satisfied by any version. It works on the lower/upper numeric bounds
// implied by comparator and caret/tilde constraints.
//
// Constraints using OR unions (||) or wildcards are treated as satisfiable
// unless a member fails earlier parsing; exact pins conflicting with an
// incompatible range are detected via the equality checks below.
func (e *Engine) unsatisfiable(ecosystem ftypes.LangType, parsed []parsedConstraint) (bool, string) {
	var lower, upper []bound
	var pins []bound

	for _, c := range parsed {
		if strings.Contains(c.raw, "||") || strings.ContainsAny(c.raw, "*xX") {
			// Union/wildcard constraints cannot be reduced to simple bounds;
			// rely on candidate evaluation rather than flagging them here.
			continue
		}
		for _, token := range splitAND(c.raw) {
			b, ok := parseBound(token)
			if !ok {
				continue
			}
			switch b.operator {
			case "=", "==":
				pins = append(pins, b)
			case ">", ">=":
				lower = append(lower, b)
			case "<", "<=":
				upper = append(upper, b)
			}
		}
	}

	// Two distinct exact pins can never both hold.
	if len(pins) >= 2 {
		first := pins[0].version
		for _, p := range pins[1:] {
			if compareNumeric(p.version, first) != 0 {
				return true, fmt.Sprintf("pinned versions %s and %s cannot both be satisfied", first, p.version)
			}
		}
	}

	// A pin outside any range is a contradiction.
	matcher := e.matcher(ecosystem)
	for _, pin := range pins {
		for _, c := range parsed {
			if c.raw == pin.raw {
				continue
			}
			ok, err := matcher.matches(pin.version, c.raw)
			if err == nil && !ok {
				return true, fmt.Sprintf("pinned version %s violates constraint %q", pin.version, c.raw)
			}
		}
	}

	// Lower bound must not exceed upper bound.
	for _, lo := range lower {
		for _, hi := range upper {
			cmp := compareNumeric(lo.version, hi.version)
			if cmp > 0 {
				return true, fmt.Sprintf("lower bound %s exceeds upper bound %s", lo.raw, hi.raw)
			}
			if cmp == 0 && (!lo.inclusive || !hi.inclusive) {
				return true, fmt.Sprintf("bounds %s and %s exclude their common endpoint", lo.raw, hi.raw)
			}
		}
	}

	return false, ""
}

// splitAND breaks a constraint into AND-separated comparator tokens.
func splitAND(raw string) []string {
	var tokens []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' '
	}) {
		part = strings.TrimSpace(part)
		if part != "" {
			tokens = append(tokens, part)
		}
	}
	return tokens
}

// parseBound converts one comparator token into a bound. Caret/tilde tokens are
// expanded into upper bounds; unsupported tokens return ok=false.
func parseBound(token string) (bound, bool) {
	m := comparatorRe.FindStringSubmatch(token)
	if m == nil {
		return bound{}, false
	}
	op := m[1]
	ver := strings.TrimSpace(m[2])
	if numericHead.FindString(ver) == "" {
		return bound{}, false
	}

	switch op {
	case "", "=", "==":
		return bound{version: ver, inclusive: true, operator: "=", raw: token}, true
	case ">":
		return bound{version: ver, inclusive: false, operator: ">", raw: token}, true
	case ">=":
		return bound{version: ver, inclusive: true, operator: ">=", raw: token}, true
	case "<":
		return bound{version: ver, inclusive: false, operator: "<", raw: token}, true
	case "<=":
		return bound{version: ver, inclusive: true, operator: "<=", raw: token}, true
	case "^", "~", "~>":
		// Caret/tilde ranges imply a lower inclusive bound; the upper bound is
		// handled implicitly because they always admit some version, and
		// contradictory upper comparators are caught via matcher checks.
		return bound{version: ver, inclusive: true, operator: ">=", raw: token}, true
	default:
		return bound{}, false
	}
}

// compareNumeric compares dotted-numeric version cores without needing an
// ecosystem parser: -1/0/1 for less/equal/greater. Non-numeric suffixes are
// ignored, and missing components count as zero.
func compareNumeric(a, b string) int {
	pa := strings.Split(numericHead.FindString(a), ".")
	pb := strings.Split(numericHead.FindString(b), ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		na, nb := 0, 0
		if i < len(pa) {
			na, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			nb, _ = strconv.Atoi(pb[i])
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
	}
	return 0
}
