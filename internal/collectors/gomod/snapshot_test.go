package gomod

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGoSnapshotKeepsOnlyExactRequirementEndpoints(t *testing.T) {
	const graph = `example.test/app example.test/left@v1.0.0
example.test/app example.test/right@v1.0.0
example.test/left@v1.0.0 example.test/core@v1.2.0
example.test/right@v1.0.0 example.test/core@v1.1.0
`
	const modules = `{"Path":"example.test/app","Main":true},
{"Path":"example.test/left","Version":"v1.0.0"},
{"Path":"example.test/right","Version":"v1.0.0"},
{"Path":"example.test/core","Version":"v1.2.0","Indirect":true}`
	for _, tc := range []struct{ name, selection, pointer string }{
		{"envelope", `{"modules":[` + modules + `]}`, "/modules/1"},
		{"native sequence", "{\"Path\":\"example.test/app\",\"Main\":true}\n" +
			"{\"Path\":\"example.test/left\",\"Version\":\"v1.0.0\"}\n" +
			"{\"Path\":\"example.test/right\",\"Version\":\"v1.0.0\"}\n" +
			"{\"Path\":\"example.test/core\",\"Version\":\"v1.2.0\",\"Indirect\":true}\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range map[string]string{GraphSnapshotFile: graph, SelectionSnapshotFile: tc.selection} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			doc, err := CollectSnapshot(filepath.Join(dir, GraphSnapshotFile), "test")
			if err != nil {
				t.Fatal(err)
			}
			ids := map[string]string{}
			for _, c := range doc.Components {
				ids[c.Name] = c.ID
				if c.Name == "example.test/left" && (c.Evidence[0].Pointer != tc.pointer ||
					tc.pointer == "" && c.Evidence[0].Line != 2) {
					t.Fatalf("incorrect selection evidence: %#v", c.Evidence)
				}
			}
			if len(doc.Components) != 4 || len(doc.Edges) != 4 {
				t.Fatal(doc.Components, doc.Edges)
			}
			found := false
			for _, edge := range doc.Edges {
				if edge.Kind == "depends_on" {
					if edge.From != ids["example.test/left"] || edge.To != ids["example.test/core"] || edge.Evidence.Line != 3 {
						t.Fatalf("lower version requirement was silently redirected: %#v", edge)
					}
					found = true
				}
			}
			if !found {
				t.Fatal("expected the exact selected requirement")
			}
		})
	}
}

func TestGoSnapshotRejectsSelectionBelowRequirement(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, GraphSnapshotFile)
	if err := os.WriteFile(graph, []byte("example.test/app example.test/core@v1.1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SelectionSnapshotFile), []byte(`{"modules":[
		{"Path":"example.test/app","Main":true},{"Path":"example.test/core","Version":"v1.0.0"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CollectSnapshot(graph, "test"); err == nil {
		t.Fatal("accepted an inconsistent selection")
	}
}
