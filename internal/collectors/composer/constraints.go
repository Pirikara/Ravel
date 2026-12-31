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
	pin, candidate := releaseConstraintPin(constraint), canonicalRelease(version)
	if pin == "" || candidate == "" {
		return true, false
	}
	return pin == candidate, true
}

func releaseConstraintPin(constraint string) string {
	constraint = strings.TrimSpace(constraint)
	if strings.HasPrefix(constraint, "==") {
		constraint = strings.TrimSpace(strings.TrimPrefix(constraint, "=="))
	} else if strings.HasPrefix(constraint, "=") {
		constraint = strings.TrimSpace(strings.TrimPrefix(constraint, "="))
	}
	return canonicalRelease(constraint)
}

func canonicalRelease(value string) string {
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

// A provider advertises a version constraint for another package name.
func literalCapabilityMatch(requirement, offer, version string) (matches, verified bool) {
	switch strings.TrimSpace(offer) {
	case "self.version":
		return literalConstraintMatch(requirement, version)
	case "*":
		return true, strings.TrimSpace(requirement) == "*" || releaseConstraintPin(requirement) != ""
	}
	pin := releaseConstraintPin(offer)
	if pin == "" {
		return true, false
	}
	return literalConstraintMatch(requirement, pin)
}
