package common

import (
	node "deps.dev/util/semver"
	semver "github.com/Masterminds/semver/v3"
)

// NodeRange checks a locked version against a Node package range. Callers
// decide separately whether to keep a reference when the range is unknown.
func NodeRange(required, version string) (matches, verified bool) {
	selected, err := semver.StrictNewVersion(version)
	if err != nil {
		return true, false
	}
	if selected.Prerelease() != "" {
		// npm allows a prerelease only if a comparator in the matching
		// alternative names a prerelease on the same major.minor.patch.
		// A generic SemVer comparison can admit a later prerelease instead.
		constraint, err := node.NPM.ParseConstraint(required)
		if err != nil {
			return true, false
		}
		return constraint.Match(version), true
	}
	constraint, err := semver.NewConstraint(required)
	if err != nil {
		return true, false
	}
	return constraint.Check(selected), true
}
