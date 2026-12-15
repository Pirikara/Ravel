package pnpm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinkedWorkspaceGraph(t *testing.T) {
	dir := t.TempDir()
	write := func(file, body string) {
		t.Helper()
		file = filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"root","dependencies":{"core":"workspace:*"}}`)
	write("packages/core/package.json", `{"name":"core","version":"1.0.0","license":"MIT","repository":"https://github.com/example/core.git"}`)
	write("packages/leaf/package.json", "\xef\xbb\xbf"+`{"name":"@test/leaf"}`)
	write("packages/other/package.json", `{"name":"other","version":"1.0.0"}`)
	write("pnpm-lock.yaml", `lockfileVersion: '9.0'
importers:
  .: {}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      core: {specifier: 'workspace:*', version: 'link:packages/core'}
  packages/core:
    devDependencies:
      alias: {version: 'link:../leaf'}
    dependencies:
      external: {version: 2.0.0}
  packages/leaf:
    optionalDependencies:
      core: {version: 'link:../core'}
  packages/other: {}
packages:
  external@2.0.0: {}
snapshots:
  external@2.0.0: {}
`)
	doc, err := Collect(filepath.Join(dir, "pnpm-lock.yaml"), "root")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{"root": "root"}
	for _, p := range doc.Components {
		seen[p.ID] = p.Name
		if p.Name == "core" && (len(p.Licenses) != 1 || p.Licenses[0].Evidence[0].Pointer != "/license" || len(doc.Development) != 1 || doc.Development[0].Evidence.Pointer != "/repository") {
			t.Fatal(p.Licenses, doc.Development)
		}
		if p.Name != "external" && (p.Kind != "application" || p.PURL != "") {
			t.Fatal(p)
		}
		if p.Name == "@test/leaf" && p.Version != "" {
			t.Fatal(p)
		}
	}
	want := map[string]string{"root>core": "", "core>@test/leaf": "group=dev", "@test/leaf>core": "optional", "core>external": "workspace=packages/core"}
	for _, e := range doc.Edges {
		key := seen[e.From] + ">" + seen[e.To]
		condition, ok := want[key]
		if !ok || !strings.Contains(e.Condition, condition) || !strings.HasPrefix(e.Evidence.Pointer, "/documents/1/importers/") || (e.From == "root") != (e.Kind == "direct") {
			t.Fatalf("%s %#v", key, e)
		}
		delete(want, key)
	}
	if len(want) != 0 || len(doc.Components) != 3 {
		t.Fatal(want, seen)
	}
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "manifest_freshness_unverified" || issue.Code == "unresolved_dependency" {
			t.Fatal(issue)
		}
	}
}

func TestLinkNeedsMatchingImporterAndManifest(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pnpm-lock.yaml")
	if err := os.Mkdir(filepath.Join(dir, "unlisted"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unlisted/package.json"), []byte(`{"name":"not-a-member","version":"1.0.0"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      missing: {version: 'link:missing'}
      unlisted: {version: 'link:unlisted'}
  missing: {}
`), 0644); err != nil {
		t.Fatal(err)
	}
	doc, err := Collect(file, "root")
	if err != nil || len(doc.Components) != 0 || len(doc.Edges) != 0 {
		t.Fatal(err, doc.Components, doc.Edges)
	}
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "unresolved_dependency" {
			return
		}
	}
	t.Fatal("missing link diagnostic")
}
