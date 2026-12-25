package integration_test

import (
	"archive/tar"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

// The file+ locator and symlink layout come from a pnpm 10 offline install of
// a locally packed npm tarball. Expectations come from package.json and the
// final image paths, not another SBOM scanner's output.
func TestOCIPnpmVirtualStoreRequiresReachablePackage(t *testing.T) {
	const base = "app/node_modules/"
	const locator = "ravel-probe@file+ravel-probe-1.0.0.tgz"
	physical := base + ".pnpm/" + locator + "/node_modules/ravel-probe/package.json"
	links := []ociTestEntry{
		{name: physical, data: []byte(`{"name":"ravel-probe","version":"1.0.0"}`)},
		{name: base + ".pnpm/orphan@2.0.0/node_modules/orphan/package.json", data: []byte(`{"name":"orphan","version":"2.0.0"}`)},
		{name: base + "ravel-probe", typeflag: tar.TypeSymlink, linkname: ".pnpm/" + locator + "/node_modules/ravel-probe"},
	}
	layout := ociTestLayout(t)
	manifest := ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: links}})
	ociTestIndex(t, layout, manifest)
	doc, output, code := ociTestScan(t, layout)
	if code != 0 || doc.Coverage.Packages != 1 || doc.Coverage.Edges != 1 || doc.Components[0].Name != "ravel-probe" || doc.Components[0].Version != "1.0.0" {
		t.Fatalf("pnpm installed package inventory incorrect: code=%d output=%s doc=%#v", code, output, doc)
	}
	if !strings.HasSuffix(doc.Components[0].Evidence[0].InputPath, "!/"+physical) || doc.Components[0].PURL == "" || doc.Components[0].PURLBasis != "ecosystem_inferred" {
		t.Fatalf("pnpm identity or provenance was guessed: %#v", doc.Components[0])
	}
	if !ociPnpmHasIssue(doc, "node_pnpm_store_unlinked") {
		t.Fatalf("unreachable store package was not reported: %#v", doc.Coverage.Issues)
	}

	whiteouted := ociTestLayout(t)
	manifest = ociTestImage(t, whiteouted, "linux", "amd64", []ociTestLayer{
		{entries: links},
		{entries: []ociTestEntry{{name: base + ".wh.ravel-probe"}}},
	})
	ociTestIndex(t, whiteouted, manifest)
	doc, output, code = ociTestScan(t, whiteouted)
	if code != 0 || doc.Coverage.Packages != 0 || !ociPnpmHasIssue(doc, "node_pnpm_store_unlinked") {
		t.Fatalf("removed pnpm link retained a package: code=%d output=%s doc=%#v", code, output, doc)
	}
}

func TestOCIPnpmStoreDependencyLinksAcrossLayers(t *testing.T) {
	const base = "app/node_modules/"
	alpha := base + ".pnpm/alpha@1.0.0/node_modules/alpha/package.json"
	beta := base + ".pnpm/beta@2.0.0/node_modules/beta/package.json"
	store := []ociTestEntry{
		{name: alpha, data: []byte(`{"name":"alpha","version":"1.0.0","dependencies":{"beta":"2.0.0"}}`)},
		{name: beta, data: []byte(`{"name":"beta","version":"2.0.0"}`)},
	}
	links := []ociTestEntry{
		{name: base + "alpha", typeflag: tar.TypeSymlink, linkname: ".pnpm/alpha@1.0.0/node_modules/alpha"},
		{name: base + ".pnpm/alpha@1.0.0/node_modules/beta", typeflag: tar.TypeSymlink, linkname: "../../beta@2.0.0/node_modules/beta"},
	}
	layout := ociTestLayout(t)
	manifest := ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: store}, {entries: links}})
	ociTestIndex(t, layout, manifest)
	doc, output, code := ociTestScan(t, layout)
	if code != 0 || doc.Coverage.Packages != 2 || doc.Coverage.Edges != 3 {
		t.Fatalf("pnpm linked dependency graph incorrect: code=%d output=%s doc=%#v", code, output, doc)
	}
	ids := map[string]string{}
	for _, component := range doc.Components {
		ids[component.Name] = component.ID
	}
	linked := false
	for _, edge := range doc.Edges {
		if edge.From == ids["alpha"] && edge.To == ids["beta"] && edge.Kind == "depends_on" && edge.Condition == "" {
			linked = true
		}
	}
	if !linked || ociPnpmHasIssue(doc, "node_installed_link_unresolved") {
		t.Fatalf("pnpm link did not establish exact dependency: edges=%#v issues=%#v", doc.Edges, doc.Coverage.Issues)
	}

	removed := ociTestLayout(t)
	manifest = ociTestImage(t, removed, "linux", "amd64", []ociTestLayer{
		{entries: store}, {entries: links},
		{entries: []ociTestEntry{{name: base + ".pnpm/beta@2.0.0/node_modules/beta/.wh.package.json"}}},
	})
	ociTestIndex(t, removed, manifest)
	doc, output, code = ociTestScan(t, removed)
	if code != 0 || doc.Coverage.Packages != 1 || !ociPnpmHasIssue(doc, "node_installed_link_unresolved") || !ociPnpmHasIssue(doc, "unresolved_dependency") {
		t.Fatalf("whiteouted pnpm target remained linked: code=%d output=%s doc=%#v", code, output, doc)
	}
}

func TestOCIPnpmUnsafeAndCyclicLinks(t *testing.T) {
	for _, target := range []string{"", "../../../../escape", "../alpha", ".pnpm/missing@1/node_modules/missing"} {
		t.Run(target, func(t *testing.T) {
			layout := ociTestLayout(t)
			manifest := ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: []ociTestEntry{
				{name: "app/node_modules/alpha", typeflag: tar.TypeSymlink, linkname: target},
			}}})
			ociTestIndex(t, layout, manifest)
			doc, output, code := ociTestScan(t, layout)
			if code != 0 || len(doc.Components) != 0 || !ociPnpmHasIssue(doc, "node_installed_link_unresolved") {
				t.Fatalf("unsafe or dangling link accepted: code=%d output=%s doc=%#v", code, output, doc)
			}
		})
	}
}

func ociPnpmHasIssue(doc model.Document, code string) bool {
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}

func TestOCIPnpmStoreLockCorrelation(t *testing.T) {
	const root = "opt/app/node_modules/"
	const store = root + ".pnpm/"
	const lock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app-lib:
        specifier: file:../app-lib
        version: file:../app-lib
packages:
  app-lib@file:../app-lib:
    resolution: {directory: ../app-lib, type: directory}
  '@test/leaf@1.0.0':
    resolution: {tarball: 'https://mirror.example.test/leaf.tgz'}
  unused@2.0.0:
    resolution: {tarball: 'https://mirror.example.test/unused.tgz'}
snapshots:
  app-lib@file:../app-lib:
    dependencies:
      '@test/leaf': 1.0.0(peer@1.0.0)
  '@test/leaf@1.0.0(peer@1.0.0)': {}
  '@test/leaf@1.0.0(peer@2.0.0)': {}
  unused@2.0.0: {}
`
	const local = "app-lib@file+..+app-lib/node_modules/app-lib"
	const leaf = "@test+leaf@1.0.0_peer@1.0.0/node_modules/@test/leaf"
	const other = "@test+leaf@1.0.0_peer@2.0.0/node_modules/@test/leaf"
	leafJSON := []byte(`{"name":"@test/leaf","version":"1.0.0"}`)
	base := []ociTestEntry{
		{name: store + "lock.yaml", data: []byte(lock)},
		{name: store + local + "/package.json", data: []byte(`{"name":"app-lib","version":"3.1.0"}`)},
		{name: store + leaf + "/package.json", data: leafJSON},
		{name: store + other + "/package.json", data: leafJSON},
		{name: root + "app-lib", typeflag: tar.TypeSymlink, linkname: ".pnpm/" + local},
		{name: root + "one", typeflag: tar.TypeSymlink, linkname: ".pnpm/" + leaf},
		{name: root + "two", typeflag: tar.TypeSymlink, linkname: ".pnpm/" + other},
		{name: "outside/node_modules/@test/leaf/package.json", data: leafJSON},
		{name: "outside/lock.yaml", data: []byte(lock)},
	}
	for _, tc := range []struct {
		name  string
		upper []ociTestEntry
		want  int
	}{
		{"present", nil, 3},
		{"removed", []ociTestEntry{{name: store + ".wh.lock.yaml"}}, 0},
		{"wrong-directory", []ociTestEntry{{name: store + "lock.yaml", data: []byte(strings.ReplaceAll(lock, "../app-lib", "../different"))}}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layout := ociTestLayout(t)
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: base}, {entries: tc.upper}}))
			doc, out, code := ociTestScan(t, layout)
			if code != 0 || len(doc.Components) != 4 || len(doc.Origins) != tc.want {
				t.Fatalf("code=%d components=%d origins=%d %s", code, len(doc.Components), len(doc.Origins), out)
			}
			paths := map[string]string{}
			for _, c := range doc.Components {
				paths[c.ID] = c.Evidence[0].InputPath
			}
			for _, o := range doc.Origins {
				if o.Status != "correlated_from_lockfile" || !strings.HasSuffix(o.Evidence.InputPath, "!/"+store+"lock.yaml") || o.Evidence.InputDigest == "" {
					t.Fatalf("bad source evidence: %+v", o)
				}
				switch {
				case strings.HasSuffix(paths[o.Occurrence], store+local+"/package.json"):
					if o.Kind != "local" || o.LocalPath != "" || o.SafeURL != "" {
						t.Fatalf("local path escaped: %+v", o)
					}
				case strings.HasSuffix(paths[o.Occurrence], store+leaf+"/package.json"), strings.HasSuffix(paths[o.Occurrence], store+other+"/package.json"):
					if o.SafeURL != "https://mirror.example.test/leaf.tgz" {
						t.Fatalf("wrong tarball: %+v", o)
					}
				default:
					t.Fatalf("crossed store boundary: %s", paths[o.Occurrence])
				}
			}
			links := 0
			for _, e := range doc.Edges {
				if e.Evidence.Method != "image-lockfile-correlation" {
					continue
				}
				links++
				if !strings.HasSuffix(paths[e.From], store+local+"/package.json") || !strings.HasSuffix(paths[e.To], store+leaf+"/package.json") || e.Condition != "lockfile_installation=unverified" {
					t.Fatalf("wrong peer: %+v", e)
				}
			}
			if (tc.want == 3 && links != 1) || (tc.want != 3 && links != 0) {
				t.Fatalf("got %d correlated dependencies", links)
			}
		})
	}
}
