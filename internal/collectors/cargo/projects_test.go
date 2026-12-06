package cargo

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestRootConditionsKeepAliasesAndLiteralVersionBranches(t *testing.T) {
	var m manifest
	data := `[package]
name = "app"
version = "0.1.0"
[dependencies]
old_core = { package = "core", version = "=1.0.0", optional = true }
new_core = { package = "core", version = "=2.0.0" }
[target.'cfg(windows)'.dependencies]
windows_core = { package = "core", version = "=1.0.0" }
`
	if err := toml.Unmarshal([]byte(data), &m); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		version string
		want    []string
	}{{"1.0.0", []string{"optional", "target=cfg(windows)"}}, {"2.0.0", []string{""}}, {"3.0.0", []string{"manifest_dependency_unmatched"}}} {
		got := indexRootConditions(m).forPackage(lockedPackage{Name: "core", Version: test.version})
		if !reflect.DeepEqual(got, test.want) {
			t.Fatalf("conditions for %s: got %v, want %v", test.version, got, test.want)
		}
	}
}

func TestRootConditionsRespectCargoPartialPinsAndBuildMetadata(t *testing.T) {
	for _, test := range []struct{ requirement, locked string }{
		{"=1", "1.8.0"}, {"=1.2", "1.2.7"},
		{"=1.2.3+declared", "1.2.3+locked"},
		{"=1.2.3-beta.1+declared", "1.2.3-beta.1+locked"},
	} {
		m := manifest{Dependencies: map[string]any{"renamed": map[string]any{"package": "core", "version": test.requirement}}}
		got := indexRootConditions(m).forPackage(lockedPackage{Name: "core", Version: test.locked})
		if !reflect.DeepEqual(got, []string{""}) {
			t.Fatalf("%s with %s: %v", test.requirement, test.locked, got)
		}
	}
}

func TestCollectLiteralWorkspaceMemberDeclarations(t *testing.T) {
	dir := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("Cargo.toml", "[workspace]\nmembers = ['member']\nresolver = '2'\n")
	write("member/Cargo.toml", "[package]\nname = 'member'\nversion = '0.1.0'\n[dependencies]\nrenamed = { package = 'core', version = '=1.0.0', optional = true }\n")
	write("Cargo.lock", "version = 4\n[[package]]\nname = 'member'\nversion = '0.1.0'\ndependencies = ['core']\n[[package]]\nname = 'core'\nversion = '1.0.0'\nsource = 'registry+https://index.example.invalid/crates'\n")
	doc, err := Collect(filepath.Join(dir, "Cargo.lock"), "workspace")
	if err != nil {
		t.Fatal(err)
	}
	var project, core string
	for _, component := range doc.Components {
		switch component.Name {
		case "member":
			project = component.ID
			if component.Kind != "application" || component.PURL != "" {
				t.Fatalf("member is not a local project: %#v", component)
			}
		case "core":
			core = component.ID
		}
	}
	var attached, direct bool
	for _, edge := range doc.Edges {
		attached = attached || edge.From == "root" && edge.To == project && edge.Kind == "project"
		direct = direct || edge.From == project && edge.To == core && edge.Kind == "direct" && edge.Condition == "optional"
		if edge.From == project && edge.To == core && (edge.Evidence.InputPath != filepath.Join(dir, "member/Cargo.toml") || edge.Evidence.InputDigest == "") {
			t.Fatalf("root condition is not bound to its member manifest: %#v", edge)
		}
	}
	if project == "" || core == "" || !attached || !direct {
		t.Fatalf("member root/condition missing: %#v", doc)
	}
	found := false
	for _, source := range doc.Sources {
		found = found || source == filepath.Join(dir, "member/Cargo.toml")
	}
	if !found {
		t.Fatal("member manifest was not retained as an input")
	}
}

func TestExcludedWorkspaceMemberDoesNotAcquireProjectEdges(t *testing.T) {
	dir := t.TempDir()
	for path, content := range map[string]string{
		"Cargo.toml":        "[workspace]\nmembers=['member']\nexclude=['member']\n",
		"member/Cargo.toml": "[package]\nname='member'\nversion='0.1.0'\n",
		"Cargo.lock":        "version=4\n[[package]]\nname='member'\nversion='0.1.0'\ndependencies=['core']\n[[package]]\nname='core'\nversion='1.0.0'\nsource='registry+https://index.example.invalid/crates'\n",
	} {
		file := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := Collect(filepath.Join(dir, "Cargo.lock"), "workspace")
	if err != nil {
		t.Fatal(err)
	}
	for _, edge := range doc.Edges {
		if edge.Kind == "project" || edge.Kind == "direct" {
			t.Fatalf("excluded member was treated as a project: %#v", edge)
		}
	}
}
