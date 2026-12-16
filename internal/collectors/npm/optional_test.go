package npm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOptionalTakesPrecedenceAtEachLocation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "package-lock.json")
	lock := `{"lockfileVersion":3,"packages":{
 "":{"dependencies":{"a":"1.0.0"},"optionalDependencies":{"a":"1.0.0"}},
 "node_modules/a":{"version":"1.0.0","dependencies":{"b":"^1","c":"1.0.0"},"optionalDependencies":{"b":"2.0.0"}},
 "node_modules/b":{"version":"2.0.0"},"node_modules/c":{"version":"1.0.0"}}}`
	manifest := `{"optionalDependencies":{"a":"1.0.0"}}`
	for path, body := range map[string]string{file: lock, filepath.Join(dir, "package.json"): manifest} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := Collect(file, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{"root": "root"}
	for _, c := range doc.Components {
		names[c.ID] = c.Name
	}
	want := map[string]string{"root/a": "optional", "a/b": "optional", "a/c": "depends_on"}
	for _, edge := range doc.Edges {
		key := names[edge.From] + "/" + names[edge.To]
		if want[key] != edge.Kind {
			t.Fatalf("unexpected edge %s: %+v", key, edge)
		}
		delete(want, key)
	}
	if len(want) > 0 {
		t.Fatalf("missing edges %v", want)
	}
	for _, i := range doc.Coverage.Issues {
		if i.Code == "unresolved_dependency" || i.Code == "manifest_freshness_unverified" {
			t.Fatalf("shadowed requirement: %+v", i)
		}
	}
}
