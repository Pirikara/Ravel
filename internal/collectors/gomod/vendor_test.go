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
		"vendor/example.test/core/core.go":      "package core\n//line upstream.go:900\nimport _ \"example.test/leaf\"\n",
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

func TestVendorImportRetainsConflictingClaimsFromUnselectedVersions(t *testing.T) {
	dir := t.TempDir()
	vendor := filepath.Join(dir, "vendor")
	for name, data := range map[string]string{
		"modules.txt": `# example.test/consumer v1.0.0
example.test/consumer
# example.test/a v1.0.0
example.test/a
# example.test/a v2.0.0+incompatible
example.test/a/sub
# example.test/a/sub v1.0.0
example.test/a/sub
`,
		"example.test/consumer/core.go": "package consumer\nimport _ \"example.test/a/sub\"\n",
		"example.test/a/sub/sub.go":     "package sub\n",
		"example.test/a/parent.go":      "package a\n",
	} {
		file := filepath.Join(vendor, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := CollectVendor(filepath.Join(vendor, "modules.txt"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 3 || len(doc.Edges) != 0 {
		t.Fatalf("conflicting package claims created a dependency: %#v", doc.Edges)
	}
}
