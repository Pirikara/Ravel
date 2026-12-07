package composer

import (
	"regexp"
	"strings"
)

var releasePin = regexp.MustCompile(`^[vV]?([0-9]+)\.([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$`)

// literalConstraintMatch verifies only complete numeric release pins and '*'.
// Composer ranges, aliases, stability and development branches require its
// solver semantics; retain their declared links with a coverage issue. Lack of
// constraint verification does not introduce a new activation condition.
func literalConstraintMatch(constraint, version string) (matches, verified bool) {
	constraint = strings.TrimSpace(constraint)
	if constraint == "*" {
		return true, true
	}
	if strings.HasPrefix(constraint, "==") {
		constraint = strings.TrimSpace(strings.TrimPrefix(constraint, "=="))
	} else if strings.HasPrefix(constraint, "=") {
		constraint = strings.TrimSpace(strings.TrimPrefix(constraint, "="))
	}
	canonical := func(value string) string {
		parts := releasePin.FindStringSubmatch(value)
		if parts == nil {
			return ""
		}
		for i := 1; i < len(parts); i++ {
			parts[i] = strings.TrimLeft(parts[i], "0")
			if parts[i] == "" {
				parts[i] = "0"
			}
		}
		return strings.Join(parts[1:], ".")
	}
	pin, candidate := canonical(constraint), canonical(version)
	if pin == "" || candidate == "" {
		return true, false
	}
	return pin == candidate, true
}
