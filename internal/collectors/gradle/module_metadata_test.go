package gradle

import (
	"os"
	"path/filepath"
	"testing"
)

func TestModuleMetadataSeparatesConstraintsAndVariantDependencies(t *testing.T) {
	input := filepath.Join(t.TempDir(), "library.module")
	data := `{
		"formatVersion": "1.1",
		"component": {"group":"test","module":"library","version":"1.0"},
		"variants": [
			{"name":"apiElements","dependencies":[{"group":"test","module":"dep","version":{"strictly":"2.0","requires":"2.0"}}],
			 "dependencyConstraints":[{"group":"test","module":"constraint","version":{"strictly":"3.0"}}]},
			{"name":"runtimeElements","dependencies":[{"group":"test","module":"minimum","version":{"requires":"4.0"}}]}
		]
	}`
	if err := os.WriteFile(input, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsModuleMetadata(input) {
		t.Fatal("Gradle publication was not recognized")
	}
	doc, err := Collect(input, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 3 || len(doc.Edges) != 2 {
		t.Fatal(doc.Components, doc.Edges)
	}
	versions := map[string]string{"test:library": "1.0", "test:dep": "2.0", "test:minimum": ""}
	conditions := map[string]string{}
	for _, edge := range doc.Edges {
		conditions[edge.To] = edge.Condition
	}
	for _, component := range doc.Components {
		if want, found := versions[component.Name]; !found || component.Version != want {
			t.Fatalf("unexpected declared module: %#v", component)
		}
		if component.Name == "test:dep" && conditions[component.ID] != "variant=apiElements" ||
			component.Name == "test:minimum" && conditions[component.ID] != "variant=runtimeElements" {
			t.Fatalf("variant was lost: %#v", doc.Edges)
		}
		delete(versions, component.Name)
	}
}
