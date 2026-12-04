package mix

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestGitRevisionIsNotDistributionVersion(t *testing.T) {
	for _, test := range []struct {
		options, target string
		valid           bool
	}{
		{`[branch: "main", subdir: "apps/core"]`, "subdirectory=apps/core", true},
		{`[tag: "v1.2.3"]`, "", true},
		{`[subdir: "."]`, "", true},
		{`[subdir: "../core"]`, "", false},
		{`[subdir: "apps/core", subdir: "other"]`, "", false},
		{`[subdir: false]`, "", false},
	} {
		t.Run(test.options, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "mix.lock")
			data := fmt.Sprintf(`%%{"benchmark_git": {:git, "https://code.example.invalid/team/library.git", "0123456789abcdef0123456789abcdef01234567", %s}}`, test.options)
			if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := Collect(file, "sample")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 1 || doc.Components[0].Name != "benchmark_git" || doc.Components[0].Version != "" {
				t.Fatalf("Git revision or tag became a release version: %#v", doc.Components)
			}
			if !test.valid {
				if len(doc.Origins) != 0 {
					t.Fatalf("invalid source directory was treated as repository root: %#v", doc.Origins)
				}
				return
			}
			if len(doc.Origins) != 1 || doc.Origins[0].Target != test.target ||
				doc.Origins[0].Revision != "0123456789abcdef0123456789abcdef01234567" {
				t.Fatalf("source identity lost: %#v", doc.Origins)
			}
		})
	}
}
