package yarn

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestBerryCompactYAMLRetainsSemanticResult(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "yarn.lock")
	manifest := `{"name":"app","version":"1.0.0","dependencies":{"core":"1.0.0"}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	separated := `__metadata:
  version: 10

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: app@workspace:.
  dependencies:
    core: npm:1.0.0

"core@npm:1.0.0":
  version: 1.0.0
  resolution: core@npm:1.0.0
  dependencies:
    leaf: npm:2.0.0

"leaf@npm:2.0.0":
  version: 2.0.0
  resolution: leaf@npm:2.0.0
`
	compact := strings.ReplaceAll(strings.ReplaceAll(separated, "\n\n", "\n"), `"`, "")
	var expected model.Document
	var firstDigest string
	for index, input := range []string{separated, compact} {
		if err := os.WriteFile(file, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		doc, err := Collect(file, "formatting")
		if err != nil {
			t.Fatal(err)
		}
		if len(doc.Components) != 2 || len(doc.Edges) != 2 {
			t.Fatalf("lost inventory/graph: %+v", doc)
		}
		digest := doc.Components[0].Evidence[0].InputDigest
		if index == 1 && digest == firstDigest {
			t.Fatal("raw input provenance did not change")
		}
		if len(doc.InputSnapshots) != 1 || doc.InputSnapshots[0].Digest != digest {
			t.Fatalf("lock snapshot does not match component evidence: %+v", doc.InputSnapshots)
		}
		firstDigest = digest
		// Only raw-byte identity and line numbers change. Logical record
		// pointers, project identity, versions, graph and scopes must remain.
		doc.InputSnapshots[0].Digest = ""
		for i := range doc.Components {
			for j := range doc.Components[i].Evidence {
				doc.Components[i].Evidence[j].InputDigest = ""
				doc.Components[i].Evidence[j].Line = 0
			}
		}
		for i := range doc.Edges {
			doc.Edges[i].Evidence.InputDigest = ""
			doc.Edges[i].Evidence.Line = 0
		}
		for i := range doc.Origins {
			doc.Origins[i].Evidence.InputDigest = ""
			doc.Origins[i].Evidence.Line = 0
		}
		if index == 0 {
			expected = doc
		} else if !reflect.DeepEqual(expected, doc) {
			t.Fatalf("formatting changed semantic output:\n%+v\n%+v", expected, doc)
		}
	}
}
