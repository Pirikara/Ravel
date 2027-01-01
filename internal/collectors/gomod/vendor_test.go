package gomod

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestVendorRecordsOnlyObservedImportsBetweenListedModules(t *testing.T) {
	dir := t.TempDir()
	for filename, data := range map[string]string{
		"vendor/modules.txt": `# example.test/core v1.0.0
example.test/core
# example.test/leaf v1.4.0
example.test/leaf
# example.test/unrelated v1.0.0
example.test/unrelated
`,
		"vendor/example.test/core/core.go":      "package core\n\nimport _ \"example.test/leaf\"\n",
		"vendor/example.test/core/other.go":     "package core\nimport _ \"example.test/leaf\"\n",
		"vendor/example.test/core/core_test.go": "package core\nimport _ \"example.test/unrelated\"\n",
		"vendor/example.test/leaf/leaf.go":      "package leaf\n",
		"vendor/example.test/unrelated/pkg.go":  "package unrelated\n",
		"vendor/example.test/unlisted/pkg.go":   "package unlisted\nimport _ \"example.test/unrelated\"\n",
	} {
		full := filepath.Join(dir, filepath.FromSlash(filename))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := CollectVendor(filepath.Join(dir, "vendor", "modules.txt"), "test")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, c := range doc.Components {
		ids[c.Name] = c.ID
	}
	var imports []model.Edge
	for _, edge := range doc.Edges {
		if edge.Kind == "depends_on" {
			imports = append(imports, edge)
		}
	}
	if len(imports) != 1 {
		t.Fatalf("expected a single import between indexed modules: %#v", imports)
	}
	edge := imports[0]
	if edge.From != ids["example.test/core"] || edge.To != ids["example.test/leaf"] ||
		edge.Condition != "build=unverified" || edge.Evidence.InputDigest == "" || edge.Evidence.Line != 3 {
		t.Fatalf("unexpected import or source evidence: %#v", edge)
	}
}
