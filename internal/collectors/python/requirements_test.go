package python

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequirementsSharedIncludes(t *testing.T) {
	file := filepath.Join("..", "..", "..", "testdata", "fixtures", "requirements-shared-includes", "requirements.txt")
	doc, err := CollectRequirements(file, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 4 || len(doc.Edges) != 4 || len(doc.Sources) != 3 || doc.Source != file {
		t.Fatalf("shared source must be collected once: components=%d edges=%d sources=%v", len(doc.Components), len(doc.Edges), doc.Sources)
	}
	for _, c := range doc.Components {
		if c.Name == "shared-base" && (c.Version != "1.2.3" || len(c.Evidence) != 1 || filepath.Base(c.Evidence[0].InputPath) != "shared.txt" || c.Evidence[0].Line != 1) {
			t.Fatalf("shared source identity or evidence lost: %#v", c)
		}
	}
}

func TestRequirementsRepeatedIncludeAndCycle(t *testing.T) {
	for _, tc := range []struct {
		name, root, child string
		cycle             bool
	}{
		{"repeated", "-r child.txt\n--requirement=./child.txt\n", "example==1.0\n", false},
		{"cycle", "-r child.txt\n", "-r requirements.txt\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, contents := range map[string]string{"requirements.txt": tc.root, "child.txt": tc.child} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			doc, err := CollectRequirementsWithin(filepath.Join(dir, "requirements.txt"), "test", dir)
			if tc.cycle {
				if err == nil || !strings.Contains(err.Error(), "cyclic") {
					t.Fatalf("include cycle must still fail: %v", err)
				}
			} else if err != nil || len(doc.Components) != 1 || len(doc.Edges) != 1 || len(doc.Sources) != 1 {
				t.Fatalf("repeated include must retain one declaration: doc=%#v err=%v", doc, err)
			}
		})
	}
}

func TestRequirementsMultipleEntrypointsShareIncludes(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"requirements.txt":     "-r shared.txt\nexample-core==1.0\n",
		"dev-requirements.txt": "-r shared.txt\nexample-tests==2.0\n",
		"shared.txt":           "example-shared==3.0\n",
		"pyproject.toml":       "[project]\nname='example-project'\nversion='0.1.0'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := CollectRequirementsFiles([]string{filepath.Join(dir, "requirements.txt"), filepath.Join(dir, "dev-requirements.txt")}, "test")
	if err != nil || len(doc.Components) != 3 || len(doc.Edges) != 3 || len(doc.Sources) != 4 || doc.Root == nil || doc.Root.Name != "example-project" {
		t.Fatalf("shared includes or project identity duplicated: %#v %v", doc, err)
	}
}
