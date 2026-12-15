package yarn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBerryOverrideNeedsRootAndLockedTarget(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "yarn.lock")
	if err := os.WriteFile(lock, []byte(`__metadata:
  version: 10
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    parent: "npm:2"
"parent@npm:2":
  version: 2.0.0
  resolution: "parent@npm:2.0.0"
  dependencies:
    "@org/leaf": "npm:1"
"@org/leaf@npm:4.0.0":
  version: 4.0.0
  resolution: "@org/leaf@npm:4.0.0"
"@org/leaf@npm:3.0.0":
  version: 3.0.0
  resolution: "@org/leaf@npm:3.0.0"
`), 0644); err != nil {
		t.Fatal(err)
	}
	for _, ex := range []struct {
		name, rule, version string
		count               int
	}{
		{"app", "@org/leaf", "3.0.0", 2}, {"app", "@org/leaf", "npm:3.0.0", 2},
		{"other", "@org/leaf", "3.0.0", 1}, {"app", "@org/leaf", "5.0.0", 1}, {"app", "parent/@org/leaf", "3.0.0", 1},
	} {
		manifest := `{"name":"` + ex.name + `","resolutions":{"` + ex.rule + `":"` + ex.version + `"}}`
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0644); err != nil {
			t.Fatal(err)
		}
		doc, err := Collect(lock, "app")
		if err != nil || len(doc.Components) != ex.count || len(doc.Edges) != ex.count {
			t.Fatal(ex, err, doc.Components, doc.Edges)
		}
	}
	for _, rules := range []string{`"parent/@org/leaf":"4.0.0","@org/leaf":"3.0.0"`, `"@org/leaf":"3.0.0","parent/@org/leaf":"4.0.0"`} {
		manifest := `{"name":"app","resolutions":{` + rules + `}}`
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0644); err != nil {
			t.Fatal(err)
		}
		doc, err := Collect(lock, "app")
		if err != nil || len(doc.Components) != 1 || len(doc.Edges) != 1 {
			t.Fatal(rules, err, doc.Components, doc.Edges)
		}
	}
}
