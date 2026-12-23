package python

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUVScriptRequirements(t *testing.T) {
	const header = "version = 1\nrevision = 3\nrequires-python = '>=3.11'\n"
	const forks = `
[[package]]
name = "kit"
version = "1.0"
source = {registry = "https://pypi.org/simple"}
[[package]]
name = "kit"
version = "2.0"
source = {registry = "https://pypi.org/simple"}
`
	for _, tc := range []struct {
		name, body, issue, target string
	}{
		{"empty", "", "", ""},
		{"absent", forks, "missing_direct_dependencies", ""},
		{"ambiguous", "[manifest]\nrequirements = [{name='kit'}]\n" + forks, "ambiguous_dependency", ""},
		{"unresolved", "[manifest]\nrequirements = [{name='kit', specifier='>=3'}]\n" + forks, "unresolved_dependency", ""},
		{"pinned", "[manifest]\nrequirements = [{name='kit', specifier='==2'}]\n" + forks, "", "2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "task.py.lock")
			if err := os.WriteFile(file, []byte(header+tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			doc, err := CollectUV(file, "script")
			if err != nil {
				t.Fatal(err)
			}
			if tc.issue != "" {
				if len(doc.Coverage.Issues) != 1 || doc.Coverage.Issues[0].Code != tc.issue {
					t.Fatal(doc.Coverage)
				}
			} else if len(doc.Coverage.Issues) != 0 {
				t.Fatal(doc.Coverage)
			}
			if tc.target != "" {
				var targetID string
				for _, c := range doc.Components {
					if c.Version == tc.target {
						targetID = c.ID
					}
				}
				if targetID == "" || len(doc.Edges) != 1 || doc.Edges[0].To != targetID {
					t.Fatal(doc.Edges, doc.Components)
				}
			} else if len(doc.Edges) != 0 {
				t.Fatal(doc.Edges)
			}
		})
	}
}
