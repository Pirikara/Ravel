package rebar

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestGitLockSourcesKeepUnknownReleaseVersion(t *testing.T) {
	const revision = "0123456789abcdef0123456789abcdef01234567"
	for _, test := range []struct {
		source, target string
		valid          bool
	}{
		{`{git, "https://code.example.invalid/library.git", {ref, "` + revision + `"}}`, "", true},
		{`{git_subdir, "https://code.example.invalid/library.git", {ref, "` + revision + `"}, "apps/core"}`, "subdirectory=apps/core", true},
		{`{git_subdir, "https://code.example.invalid/library.git", {ref, "` + revision + `"}, "."}`, "", true},
		{`{git_subdir, "https://code.example.invalid/library.git", {ref, "` + revision + `"}, "../core"}`, "", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "rebar.lock")
			data := fmt.Sprintf(`{"1.2.0", [{<<"benchmark_git">>, %s, 0}]}.`, test.source)
			if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := CollectLock(file, "sample")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 1 || doc.Components[0].Version != "" || doc.Components[0].PURL != "" {
				t.Fatalf("Git source became a release coordinate: %#v", doc.Components)
			}
			if !test.valid {
				if len(doc.Origins) != 0 {
					t.Fatalf("invalid subdirectory became a repository-root origin: %#v", doc.Origins)
				}
				return
			}
			if len(doc.Origins) != 1 || doc.Origins[0].Revision != revision || doc.Origins[0].Target != test.target {
				t.Fatalf("lost source identity: %#v", doc.Origins)
			}
		})
	}
}
