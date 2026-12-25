// Package rubyversion verifies RubyGems constraints on numeric releases.
package rubyversion

import (
	"regexp"
	"strconv"
	"strings"
)

var numericVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)

var prereleaseBound = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*)\.[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)*$`)

// Match supports numeric candidates. A bound can also have a dotted
// prerelease suffix. Comparing two prereleases is outside this subset.
func Match(version string, requirements []string) (match, known bool) {
	actual, ok := parseNumericVersion(version)
	if !ok {
		return false, false
	}
	for _, requirement := range requirements {
		parts := strings.SplitN(requirement, " ", 2)
		if len(parts) != 2 {
			return false, false
		}
		bound := parts[1]
		if len(bound) > 128 {
			return false, false
		}
		pre := prereleaseBound.FindStringSubmatch(bound)
		if pre != nil {
			// RubyGems bumps the release portion for the upper limit of ~>.
			bound = pre[1]
		}
		want, ok := parseNumericVersion(bound)
		if !ok {
			return false, false
		}
		comparison := compareNumericVersions(actual, want)
		if comparison == 0 && pre != nil {
			// A final release sorts after all prereleases of the same version.
			comparison = 1
		}
		satisfied := false
		switch parts[0] {
		case ">=":
			satisfied = comparison >= 0
		case ">":
			satisfied = comparison > 0
		case "<=":
			satisfied = comparison <= 0
		case "<":
			satisfied = comparison < 0
		case "=":
			satisfied = comparison == 0
		case "!=":
			satisfied = comparison != 0
		case "~>":
			upper := append([]uint64(nil), want...)
			index := 0
			if len(upper) > 1 {
				index = len(upper) - 2
			}
			upper[index]++
			upper = upper[:index+1]
			satisfied = comparison >= 0 && compareNumericVersions(actual, upper) < 0
		default:
			return false, false
		}
		if !satisfied {
			return false, true
		}
	}
	return true, true
}

func parseNumericVersion(value string) ([]uint64, bool) {
	if len(value) > 128 || !numericVersion.MatchString(value) {
		return nil, false
	}
	parts := strings.Split(value, ".")
	if len(parts) > 16 {
		return nil, false
	}
	result := make([]uint64, 0, len(parts))
	for _, part := range parts {
		if len(part) > 9 {
			return nil, false
		}
		value, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, false
		}
		result = append(result, value)
	}
	return result, true
}

func compareNumericVersions(a, b []uint64) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var left, right uint64
		if i < len(a) {
			left = a[i]
		}
		if i < len(b) {
			right = b[i]
		}
		if left < right {
			return -1
		}
		if left > right {
			return 1
		}
	}
	return 0
}
