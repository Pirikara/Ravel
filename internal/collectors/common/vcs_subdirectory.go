package common

import (
	"path"
	"strings"
	"unicode"
)

// VCSSubdirectoryTarget preserves a repository-relative source directory.
// Empty and dot denote the repository root, which needs no target annotation.
func VCSSubdirectoryTarget(subdir string) (string, bool) {
	if subdir == "" || subdir == "." {
		return "", true
	}
	if len(subdir) > 4096 || path.IsAbs(subdir) || path.Clean(subdir) != subdir ||
		subdir == ".." || strings.HasPrefix(subdir, "../") || strings.Contains(subdir, "\\") ||
		strings.IndexFunc(subdir, unicode.IsControl) >= 0 {
		return "", false
	}
	return "subdirectory=" + subdir, true
}
