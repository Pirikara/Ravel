// Package rubyversion verifies bounded numeric RubyGems version requirements.
package rubyversion

import (
	"regexp"
	"strconv"
	"strings"
)

var numericVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)

// Match returns known=false for syntax or versions outside the numeric subset.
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
		want, ok := parseNumericVersion(parts[1])
		if !ok {
			return false, false
		}
		comparison := compareNumericVersions(actual, want)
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
