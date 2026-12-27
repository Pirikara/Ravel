package common

import (
	node "deps.dev/util/semver"
	semver "github.com/Masterminds/semver/v3"
)

// NodeRange checks a locked version against a Node package range. Callers
// decide separately whether to keep a reference when the range is unknown.
func NodeRange(required, version string) (matches, verified bool) {
	// Locked versions must be concrete. The npm parser also accepts partial
	// versions and wildcards, which only make sense on the requirement side.
	if _, err := semver.StrictNewVersion(version); err != nil {
		return true, false
	}
	// Use npm semantics for stable and prerelease versions alike. In
	// particular, ~0.0.0 ends at 0.1.0 and is not an unbounded range.
	selected, err := node.NPM.Parse(version)
	if err != nil {
		return true, false
	}
	constraint, err := node.NPM.ParseConstraint(required)
	if err != nil {
		return true, false
	}
	return constraint.MatchVersion(selected), true
}
