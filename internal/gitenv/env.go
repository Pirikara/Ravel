// Package gitenv prepares noninteractive Git commands scoped by their caller.
package gitenv

import (
	"os"
	"strings"
)

// ForDirectory lets git -C select a worktree even when invoked by a hook.
func ForDirectory() []string {
	var env []string
	// A caller running in a Git hook can inherit paths to another index or
	// working tree. Temporary checkouts must use their own repository.
	for _, v := range os.Environ() {
		key, _, _ := strings.Cut(v, "=")
		switch strings.ToUpper(key) {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX", "RAVEL_GITHUB_TOKEN":
			continue
		}
		env = append(env, v)
	}
	return append(env, "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_NO_LAZY_FETCH=1")
}
