package bundler

import (
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/rubyversion"
)

var numericGemRequirement = regexp.MustCompile(`^(>=|<=|~>|!=|=|>|<)?\s*([0-9]+(?:\.[0-9]+)*)$`)

func parseDependency(line string, number int) dependency {
	value := strings.TrimSuffix(strings.TrimSpace(line), "!")
	name, constraint, found := strings.Cut(value, "(")
	result := dependency{name: strings.TrimSpace(name), line: number}
	if found {
		result.constraint = strings.TrimSpace(strings.TrimSuffix(constraint, ")"))
	}
	return result
}

// Numeric requirements use the same RubyGems matcher as installed image gems.
// Unsupported prereleases or expressions remain explicitly unverified in
// coverage, without changing the presence of their declared dependency link.
func literalGemConstraintMatch(constraint, version string) (matches, verified bool) {
	constraint = strings.TrimSpace(constraint)
	if constraint == "" || constraint == "*" {
		return true, true
	}
	var requirements []string
	for _, part := range strings.Split(constraint, ",") {
		match := numericGemRequirement.FindStringSubmatch(strings.TrimSpace(part))
		if match == nil {
			return true, false
		}
		operator := match[1]
		if operator == "" {
			operator = "="
		}
		requirements = append(requirements, operator+" "+match[2])
	}
	matches, verified = rubyversion.Match(version, requirements)
	return matches || !verified, verified
}
