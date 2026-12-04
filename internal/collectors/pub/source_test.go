package pub

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestGitSourceSubdirectory(t *testing.T) {
	for _, test := range []struct {
		path, target string
		valid        bool
	}{
		{"packages/core", "subdirectory=packages/core", true},
		{".", "", true}, {"", "", true}, {"../core", "", false},
	} {
		t.Run(test.path, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pubspec.lock")
			data := fmt.Sprintf(`packages:
  benchmark_core:
    dependency: "direct main"
    source: git
    version: "1.2.3"
    description:
      url: "https://code.example.invalid/team/library.git"
      ref: "release/2"
      resolved-ref: "0123456789abcdef0123456789abcdef01234567"
      path: %q
`, test.path)
			if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := Collect(file, "sample")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 1 || doc.Components[0].Version != "1.2.3" || len(doc.Edges) != 1 {
				t.Fatalf("lost package or direct declaration: %#v", doc)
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
