package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestGitSourceSubdirectoryExports(t *testing.T) {
	const revision = "0123456789abcdef0123456789abcdef01234567"
	const location = "git+https://code.example.invalid/team/library.git@" + revision + "#packages/core"
	for _, test := range []struct{ filename, input, version string }{
		{"pubspec.lock", `packages:
  benchmark_core:
    dependency: "direct main"
    source: git
    version: "1.2.3"
    description:
      url: "https://code.example.invalid/team/library.git"
      ref: "release/2"
      resolved-ref: "` + revision + `"
      path: packages/core
`, "1.2.3"},
		{"mix.lock", `%{"benchmark_core": {:git, "https://code.example.invalid/team/library.git", "` + revision + `", [tag: "v1.2.3", subdir: "packages/core"]}}`, ""},
		{"rebar.lock", `{"1.2.0", [{<<"benchmark_core">>, {git_subdir, "https://code.example.invalid/team/library.git", {ref, "` + revision + `"}, "packages/core"}, 0}]}.`, ""},
	} {
		t.Run(test.filename, func(t *testing.T) {
			input := filepath.Join(t.TempDir(), test.filename)
			if err := os.WriteFile(input, []byte(test.input), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
				out, err := exec.Command(executable, "scan", input, "--format", format).Output()
				if err != nil {
					if exit, ok := err.(*exec.ExitError); ok {
						t.Fatalf("%s: %v: %s", format, err, exit.Stderr)
					}
					t.Fatalf("%s: %v", format, err)
				}
				if !json.Valid(out) {
					t.Fatalf("%s produced invalid JSON", format)
				}
				if format == "ravel-json" {
					var doc model.Document
					if err := json.Unmarshal(out, &doc); err != nil {
						t.Fatal(err)
					}
					if len(doc.Components) != 1 || doc.Components[0].Version != test.version || len(doc.Origins) != 1 ||
						doc.Origins[0].Target != "subdirectory=packages/core" || doc.Origins[0].Revision != revision {
						t.Fatalf("Git source or version lost: %#v", doc)
					}
				} else if !strings.Contains(string(out), location) {
					t.Fatalf("%s lost revision-specific subdirectory location: %s", format, out)
				}
			}
		})
	}
}
