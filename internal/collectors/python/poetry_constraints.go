package python

import (
	"regexp"
	"strings"
)

var poetryLiteralPin = regexp.MustCompile(`^(?:===|==|=)?[vV]?[0-9][A-Za-z0-9.!+_-]*$`)
var poetryReleaseVersion = regexp.MustCompile(`^[vV]?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)$`)
var poetryClause = regexp.MustCompile(`^(===|==|!=|<=|>=|~=|<|>|=|~|\^)?\s*([vV]?[0-9][A-Za-z0-9.!+_-]*)$`)

// Return epoch followed by release components. Compare decimal strings to
// avoid narrowing an arbitrary length Python version to machine integers.
func poetryRelease(text string) []string {
	match := poetryReleaseVersion.FindStringSubmatch(text)
	if match == nil {
		return nil
	}
	parts := append([]string{match[1]}, strings.Split(match[2], ".")...)
	for i, part := range parts {
		parts[i] = strings.TrimLeft(part, "0")
		if parts[i] == "" {
			parts[i] = "0"
		}
	}
	return parts
}

func releasePart(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return "0"
}

func compareReleases(a, b []string) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		x, y := releasePart(a, i), releasePart(b, i)
		if len(x) != len(y) {
			return len(x) - len(y)
		}
		if x != y {
			return strings.Compare(x, y)
		}
	}
	return 0
}

// Filter locked candidates only. Marker activation and ordering of pre,
// post, dev and local versions are outside this numeric release subset.
func poetryConstraintMatch(constraint, version string) (bool, bool) {
	if strings.Contains(constraint, "||") {
		return false, false
	}
	installed := poetryRelease(version)
	unknown := false
	for _, part := range strings.Split(constraint, ",") {
		clause := poetryClause.FindStringSubmatch(strings.TrimSpace(part))
		if clause == nil {
			unknown = true
			continue
		}
		op, value := clause[1], clause[2]
		if op == "===" {
			if value != version {
				return false, true
			}
			continue
		}
		if value == version && (op == "" || op == "=" || op == "==") {
			continue
		}
		required := poetryRelease(value)
		if installed == nil || required == nil || (op == "~=" && len(required) < 3) {
			unknown = true
			continue
		}
		if !poetryReleaseMatches(installed, op, required) {
			return false, true
		}
	}
	return !unknown, !unknown
}

func poetryReleaseMatches(installed []string, op string, required []string) bool {
	order := compareReleases(installed, required)
	switch op {
	case "", "=", "==":
		return order == 0
	case "!=":
		return order != 0
	case "<":
		return order < 0
	case "<=":
		return order <= 0
	case ">":
		return order > 0
	case ">=":
		return order >= 0
	}

	// Compatible releases share a prefix as well as a lower bound.
	// Index zero is the epoch, which must always agree.
	var prefix int
	switch op {
	case "~=":
		prefix = len(required) - 1
	case "~":
		prefix = min(3, len(required))
	case "^":
		prefix = 2
		// Caret upper bounds advance at most the patch component.
		for prefix < min(len(required), 4) && required[prefix-1] == "0" {
			prefix++
		}
	default:
		return false
	}
	for i := 0; i < prefix; i++ {
		if releasePart(installed, i) != required[i] {
			return false
		}
	}
	return order >= 0
}
