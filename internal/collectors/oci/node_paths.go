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
	const marker = "node_modules/"
	for offset := 0; ; {
		i := strings.Index(name[offset:], marker)
		if i < 0 {
			return
		}
		i += offset
		offset = i + len(marker)
		if i > 0 && name[i-1] != '/' {
			continue
		}
		segment, rest, nested := strings.Cut(name[offset:], "/")
		end := offset + len(segment)
		if strings.HasPrefix(segment, "@") {
			if !nested {
				continue
			}
			pkg, _, _ := strings.Cut(rest, "/")
			end += 1 + len(pkg)
		}
		root := name[:end]
		if _, seen := paths[root]; !seen && npm.IsInstalledPackagePath(root+"/package.json") {
			paths[root] = struct{}{}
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
