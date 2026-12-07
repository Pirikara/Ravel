package yarn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBerryBoundPatchAndManifestScopes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"app","version":"1.0.0","devDependencies":{"core":"patch:core@npm%3A1.0.0#./patches/core.patch"}}`)
	lock := `__metadata:
  version: 10
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    core: "patch:core@npm%3A1.0.0#./patches/core.patch"
"core@patch:core@npm%3A1.0.0#./patches/core.patch::locator=app%40workspace%3A.":
  version: 1.0.0
  resolution: "core@patch:core@npm%3A1.0.0#./patches/core.patch::version=1.0.0&locator=app%40workspace%3A."
`
	write("yarn.lock", lock)
	doc, err := Collect(filepath.Join(dir, "yarn.lock"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || len(doc.Edges) != 1 || doc.Edges[0].Condition != "group=dev" {
		t.Fatalf("components=%+v edges=%+v", doc.Components, doc.Edges)
	}
	if p := doc.Components[0].Evidence[0].Pointer; !strings.Contains(p, "#.~1patches~1core.patch") {
		t.Fatalf("non-addressable record pointer: %q", p)
	}
	// A different parent's bound descriptor cannot satisfy this declaration.
	write("yarn.lock", strings.Replace(lock, "::locator=app%40workspace%3A.\":", "::locator=other%40workspace%3A.\":", 1))
	doc, err = Collect(filepath.Join(dir, "yarn.lock"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Edges) != 0 {
		t.Fatalf("invented bound patch edge: %+v", doc.Edges)
	}
}

func TestBerryOverlappingManifestGroupsRemainSeparate(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","dependencies":{"core":"1.0.0"},"devDependencies":{"core":"1.0.0"}}`), 0600)
	lock := []byte("__metadata:\n  version: 10\napp@workspace:.:\n  version: 0.0.0-use.local\n  resolution: app@workspace:.\n  dependencies:\n    core: npm:1.0.0\ncore@npm:1.0.0:\n  version: 1.0.0\n  resolution: core@npm:1.0.0\n")
	os.WriteFile(filepath.Join(dir, "yarn.lock"), lock, 0600)
	doc, err := Collect(filepath.Join(dir, "yarn.lock"), "test")
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]bool{}
	for _, edge := range doc.Edges {
		if edge.From == "root" {
			scopes[edge.Condition] = true
		}
	}
	if len(scopes) != 2 || !scopes[""] || !scopes["group=dev"] {
		t.Fatalf("lost declaration groups: %+v", doc.Edges)
	}
}

func TestBerryRecordPointerKeepsCredentialRedaction(t *testing.T) {
	for _, key := range []string{"core@https://user:secret@example.test/core.tgz", "core@https://example.test/core.tgz?token=secret", "core@patch:core@https%3A%2F%2Fuser%3Asecret%40example.test%2Fcore.tgz#patch"} {
		pointer := berryRecordPointer(key)
		if !strings.HasPrefix(pointer, "/entries/") || strings.Contains(pointer, "secret") {
			t.Fatal(pointer)
		}
	}
	if p := berryRecordPointer("@scope/core@npm:1.0.0"); p != "/@scope~1core@npm:1.0.0" {
		t.Fatal(p)
	}
}
