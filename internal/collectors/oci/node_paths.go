package oci

import (
	"maps"
	"path"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/npm"
)

// A tar may imply the directories above a file without listing them. Keep
// just the paths at which the installed dependency resolver looks for packages.
func recordNodePackagePaths(paths map[string]struct{}, name string) {
	for current := name; strings.Contains(current, "node_modules/"); current = path.Dir(current) {
		if _, seen := paths[current]; seen {
			return
		}
		if npm.IsInstalledPackagePath(current + "/package.json") {
			paths[current] = struct{}{}
		}
	}
}

// Layer removals affect only paths from lower layers. For an opaque whiteout
// the marker's own parent directory is already in the added set.
func applyNodePackagePaths(paths, added, removed map[string]struct{}) {
	if len(removed) != 0 {
		for name := range paths {
			for current := name; ; current = path.Dir(current) {
				if _, found := removed[current]; found {
					delete(paths, name)
					break
				}
				if current == "." {
					break
				}
			}
		}
	}
	maps.Copy(paths, added)
}
