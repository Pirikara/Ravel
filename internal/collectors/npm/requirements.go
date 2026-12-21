package npm

import (
	"path"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

func matchesNpmRequirementAt(required string, target *item, location string) (bool, bool) {
	if strings.HasPrefix(required, "file:") && localLockLocation(target.location) &&
		!strings.Contains("/"+target.location+"/", "/node_modules/") {
		return path.Join(location, strings.TrimPrefix(required, "file:")) == target.location, true
	}
	return matchesNpmRequirement(required, target)
}

// matchesNpmRequirement checks ranges only when the lockfile gives enough
// information. Unknown selectors retain their edge with partial coverage.
func matchesNpmRequirement(required string, target *item) (matches, verified bool) {
	if required == "" {
		return true, false
	}
	// npm accepts an already locked prerelease for an explicit wildcard.
	if strings.TrimSpace(required) == "*" {
		return true, target.data.Version != ""
	}
	if strings.HasPrefix(required, "npm:") {
		alias := strings.TrimPrefix(required, "npm:")
		at := strings.LastIndex(alias, "@")
		name, constraint := alias, ""
		if at > 0 {
			name, constraint = alias[:at], alias[at+1:]
		}
		if target.data.Name == "" {
			return true, false
		}
		if target.data.Name != name {
			return false, true
		}
		if constraint == "" {
			return true, false
		}
		return matchesNpmRange(constraint, target)
	}
	if required == target.data.Version || required == target.data.Resolved {
		return true, true
	}
	return matchesNpmRange(required, target)
}

func matchesNpmRange(required string, target *item) (matches, verified bool) {
	return common.NodeRange(required, target.data.Version)
}

// A version under node_modules does not prove registry resolution. Apply
// selectors to the resolved occurrence so a local copy cannot affect a
// different occurrence of the same package. Explicit resolved URLs win.
func checkInferredSource(c *model.Component, required string) {
	if c.PURLBasis != "ecosystem_inferred" {
		return
	}
	selector := strings.TrimSpace(required)
	if alias, ok := strings.CutPrefix(selector, "npm:"); ok {
		if alias == c.Name {
			return
		}
		if constraint, matches := strings.CutPrefix(alias, c.Name+"@"); matches {
			selector = constraint
		}
	}
	// Paths, Git shorthands, URL schemes and tarballs are not registry
	// ranges or tags. Keep the occurrence but withhold a public identity.
	if strings.ContainsAny(selector, `:/\#`) || selector == "." || selector == ".." ||
		strings.HasSuffix(selector, ".tgz") || strings.HasSuffix(selector, ".tar.gz") || strings.HasSuffix(selector, ".tar") {
		c.PURL, c.PURLBasis = "", ""
		c.RegistryAmbiguous = true
	}
}
