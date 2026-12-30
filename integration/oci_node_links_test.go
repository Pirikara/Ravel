package integration_test

import (
	"archive/tar"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestOCINodeManifestHardlinks(t *testing.T) {
	const source = "cache/files/opaque"
	const base = "app/node_modules/"
	data := []byte(`{"name":"leaf","version":"1.2.3"}`)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	for _, encoding := range []string{"plain", "gzip", "zstd"} {
		t.Run(encoding, func(t *testing.T) {
			layout := ociTestLayout(t)
			layers := []ociTestLayer{
				{gzip: encoding == "gzip", zstd: encoding == "zstd", entries: []ociTestEntry{
					{name: source, data: data},
					{name: base + "leaf/package.json", typeflag: tar.TypeLink, linkname: "./" + source},
					{name: base + "nested/node_modules/leaf/package.json", typeflag: tar.TypeLink, linkname: base + "leaf/package.json"},
					{name: base + "removed/package.json", typeflag: tar.TypeLink, linkname: source},
				}},
				{entries: []ociTestEntry{
					{name: source, data: []byte(`{"name":"new","version":"9.0.0"}`)},
					{name: base + ".wh.removed"},
				}},
			}
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", layers))
			doc, output, code := ociTestScan(t, layout)
			if code != 0 || len(doc.Components) != 2 {
				t.Fatalf("hardlinked installs: code=%d output=%s components=%v", code, output, doc.Components)
			}
			paths := map[string]bool{}
			for _, c := range doc.Components {
				if c.Name != "leaf" || c.Version != "1.2.3" || len(c.Evidence) == 0 || c.Evidence[0].InputDigest != digest {
					t.Fatalf("wrong hardlink metadata: %#v", c)
				}
				_, p, _ := strings.Cut(c.Evidence[0].InputPath, "!/")
				paths[p] = true
			}
			if !paths[base+"leaf/package.json"] || !paths[base+"nested/node_modules/leaf/package.json"] {
				t.Fatalf("wrong evidence paths: %v", paths)
			}
		})
	}
}

func TestOCINodeRejectsInvalidManifestHardlinks(t *testing.T) {
	for _, target := range []string{"missing", "../outside", "symlink", "later", "duplicate", "oversize"} {
		t.Run(target, func(t *testing.T) {
			layout := ociTestLayout(t)
			data := []byte(`{"name":"leaf","version":"1.0.0"}`)
			entries := []ociTestEntry{{name: "node_modules/leaf/package.json", typeflag: tar.TypeLink, linkname: target}}
			switch target {
			case "duplicate":
				entries = append([]ociTestEntry{{name: target, data: data}, {name: target, data: data}}, entries...)
			case "symlink":
				entries = append([]ociTestEntry{{name: "file", data: data}, {name: target, typeflag: tar.TypeSymlink, linkname: "file"}}, entries...)
			case "later":
				entries = append(entries, ociTestEntry{name: target, data: data})
			case "oversize":
				entries = append([]ociTestEntry{{name: target, data: make([]byte, (2<<20)+1)}}, entries...)
			}
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: entries}}))
			_, output, code := ociTestScan(t, layout)
			if code == 0 || !strings.Contains(output, "hardlink") {
				t.Fatalf("invalid target: code=%d output=%s", code, output)
			}
		})
	}
}

func TestOCINodeHardlinkBudget(t *testing.T) {
	for _, source := range []string{"cache/object", "app/node_modules/first/package.json"} {
		t.Run(source, func(t *testing.T) {
			layout := ociTestLayout(t)
			entries := []ociTestEntry{{name: source, data: make([]byte, 2<<20)}}
			for i := 0; i < 65; i++ {
				entries = append(entries, ociTestEntry{name: fmt.Sprintf("app/node_modules/pkg%d/package.json", i), typeflag: tar.TypeLink, linkname: source})
			}
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: entries}}))
			_, output, code := ociTestScan(t, layout)
			if code == 0 || !strings.Contains(output, "too much installed Node package metadata") {
				t.Fatalf("logical install size limit: code=%d output=%s", code, output)
			}
		})
	}
}

func TestOCIPnpmHiddenHoist(t *testing.T) {
	const base = "app/node_modules/"
	const store = base + ".pnpm/"
	entries := []ociTestEntry{
		{name: store + "consumer@1.0.0/node_modules/consumer/package.json", data: []byte(`{"name":"consumer","version":"1.0.0","dependencies":{"@scope/leaf":"2.0.0","peer":"1.0.0"}}`)},
		{name: base + "consumer", typeflag: tar.TypeSymlink, linkname: ".pnpm/consumer@1.0.0/node_modules/consumer"},
		{name: store + "@scope+leaf@2.0.0/node_modules/@scope/leaf/package.json", data: []byte(`{"name":"@scope/leaf","version":"2.0.0"}`)},
		{name: store + "node_modules/@scope/leaf", typeflag: tar.TypeSymlink, linkname: "../../@scope+leaf@2.0.0/node_modules/@scope/leaf"},
		{name: store + "peer@1.0.0/node_modules/peer/package.json", data: []byte(`{"name":"peer","version":"1.0.0"}`)},
		{name: store + "node_modules/peer", typeflag: tar.TypeSymlink, linkname: "../peer@1.0.0/node_modules/peer"},
		{name: base + "peer/package.json", data: []byte(`{"name":"peer","version":"9.0.0"}`)},
		{name: base + "outside/package.json", data: []byte(`{"name":"outside","version":"1.0.0","dependencies":{"peer":"9.0.0"}}`)},
	}
	layout := ociTestLayout(t)
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: entries}}))
	doc, output, code := ociTestScan(t, layout)
	if code != 0 || len(doc.Components) != 5 {
		t.Fatalf("hoisted packages: code=%d output=%s coverage=%#v", code, output, doc.Coverage)
	}
	ids := map[string]string{}
	for _, c := range doc.Components {
		ids[c.ID] = c.Name + "@" + c.Version
	}
	edges := map[string]string{}
	for _, e := range doc.Edges {
		if e.Kind == "depends_on" && ids[e.From] != "" {
			edges[ids[e.From]+" -> "+ids[e.To]] = e.Condition
		}
	}
	if len(edges) != 3 || edges["consumer@1.0.0 -> @scope/leaf@2.0.0"] != "resolution=ancestor_lookup" || edges["consumer@1.0.0 -> peer@1.0.0"] != "resolution=ancestor_lookup" || edges["outside@1.0.0 -> peer@9.0.0"] != "resolution=ancestor_lookup" {
		t.Fatalf("unexpected hoist resolution: %v", edges)
	}
}

func TestOCINodeInstalledCaretExports(t *testing.T) {
	const base = "app/node_modules/"
	const child = base + "consumer/node_modules/"
	const leaf = `{"name":"@demo/leaf","version":"1.3.0"}`
	entries := []ociTestEntry{
		{name: base + "consumer/package.json", data: []byte(`{"name":"consumer","version":"1.0.0","dependencies":{"@demo/leaf":"^1.2.0","common":"^2.0.0"},"optionalDependencies":{"extra":"^1.0.0"}}`)},
		{name: child + "@demo/leaf/package.json", data: []byte(leaf)},
		{name: base + "@demo/leaf/package.json", data: []byte(leaf)},
		{name: child + "extra/package.json", data: []byte(`{"name":"extra","version":"1.2.0"}`)},
		{name: base + "common/package.json", data: []byte(`{"name":"common","version":"2.2.0"}`)},
	}
	layout := ociTestLayout(t)
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: entries}}))
	doc, output, code := ociTestScan(t, layout)
	if code != 0 || len(doc.Components) != len(entries) {
		t.Fatalf("scan failed: code=%d output=%s", code, output)
	}
	ids := map[string]string{}
	for _, c := range doc.Components {
		_, location, _ := strings.Cut(c.Evidence[0].InputPath, "!/")
		ids[location] = c.ID
	}
	want := map[string]struct{ condition, pointer string }{
		ids[child+"@demo/leaf/package.json"]: {"", "/dependencies/@demo~1leaf"},
		ids[child+"extra/package.json"]:      {"optional && constraint=(^1.0.0)", "/optionalDependencies/extra"},
		ids[base+"common/package.json"]:      {"", "/dependencies/common"},
	}
	for _, e := range doc.Edges {
		if e.From != ids[base+"consumer/package.json"] {
			continue
		}
		w, ok := want[e.To]
		if !ok || e.Kind != "depends_on" || e.Condition != w.condition || e.Evidence.Pointer != w.pointer {
			t.Fatalf("unexpected installed edge: %+v", e)
		}
		delete(want, e.To)
	}
	if len(want) != 0 {
		t.Fatalf("missing installed edges: %v", want)
	}
	checkImageExports(t, layout, doc)
}

func TestOCINodeInstalledManifestShadowing(t *testing.T) {
	const base = "app/node_modules/"
	const client = base + "client/package.json"
	const nearDir = base + "client/node_modules/leaf"
	const near = nearDir + "/package.json"
	const far = base + "leaf/package.json"
	const symlinkTarget = "other/node_modules/leaf/package.json"
	const leaf = `{"name":"leaf","version":"1.0.0"}`
	cases := []struct {
		name           string
		layers         []ociTestLayer
		wantTarget     string
		invalidPath    string
		wantUnresolved bool
		wantMismatch   bool
	}{
		{
			name: "missing", wantTarget: far,
		},
		{
			name: "empty package directory", wantUnresolved: true,
			layers: []ociTestLayer{{entries: []ociTestEntry{{name: nearDir, typeflag: tar.TypeDir}}}},
		},
		{
			name: "implicit directory without manifest", wantUnresolved: true,
			layers: []ociTestLayer{{entries: []ociTestEntry{{name: nearDir + "/lib/index.js", data: []byte("module.exports = 1")}}}},
		},
		{
			name: "matching", wantTarget: near,
			layers: []ociTestLayer{{entries: []ociTestEntry{{name: near, data: []byte(leaf)}}}},
		},
		{
			name: "conflicting version", wantMismatch: true,
			layers: []ociTestLayer{{entries: []ociTestEntry{{name: near, data: []byte(`{"name":"leaf","version":"2.0.0"}`)}}}},
		},
		{
			name: "malformed", invalidPath: near, wantUnresolved: true,
			layers: []ociTestLayer{{entries: []ociTestEntry{{name: near, data: []byte("{")}}}},
		},
		{
			name: "symlink to malformed", invalidPath: symlinkTarget, wantUnresolved: true,
			layers: []ociTestLayer{{entries: []ociTestEntry{
				{name: base + "client/node_modules/leaf", typeflag: tar.TypeSymlink, linkname: "/other/node_modules/leaf"},
				{name: symlinkTarget, data: []byte("{")},
			}}},
		},
		{
			name: "symlink to empty directory", wantUnresolved: true,
			layers: []ociTestLayer{{entries: []ociTestEntry{
				{name: nearDir, typeflag: tar.TypeSymlink, linkname: "/other/node_modules/leaf"},
				{name: "other/node_modules/leaf", typeflag: tar.TypeDir},
			}}},
		},
		{
			name: "removed package", wantTarget: far,
			layers: []ociTestLayer{
				{entries: []ociTestEntry{{name: near, data: []byte("{")}}},
				{entries: []ociTestEntry{{name: base + "client/node_modules/.wh.leaf"}}},
			},
		},
		{
			name: "removed manifest only", wantUnresolved: true,
			layers: []ociTestLayer{
				{entries: []ociTestEntry{{name: near, data: []byte(leaf)}}},
				{entries: []ociTestEntry{{name: nearDir + "/.wh.package.json"}}},
			},
		},
		{
			name: "opaque package directory", wantUnresolved: true,
			layers: []ociTestLayer{
				{entries: []ociTestEntry{{name: near, data: []byte(leaf)}}},
				{entries: []ociTestEntry{{name: nearDir + "/.wh..wh..opq"}}},
			},
		},
		{
			name: "opaque parent directory", wantTarget: far,
			layers: []ociTestLayer{
				{entries: []ociTestEntry{{name: nearDir, typeflag: tar.TypeDir}}},
				{entries: []ociTestEntry{{name: base + "client/node_modules/.wh..wh..opq"}}},
			},
		},
		{
			name: "package path replaced by file", wantUnresolved: true,
			layers: []ociTestLayer{
				{entries: []ociTestEntry{{name: near, data: []byte(leaf)}}},
				{entries: []ociTestEntry{{name: nearDir}}},
			},
		},
	}
	for _, tc := range cases {
		selectors := []string{"1.0.0", "^1.0.0"}
		if tc.wantUnresolved {
			selectors = append(selectors, "*")
		}
		for _, selector := range selectors {
			t.Run(tc.name+"/"+selector, func(t *testing.T) {
				layout := ociTestLayout(t)
				layers := append([]ociTestLayer{{entries: []ociTestEntry{
					{name: client, data: []byte(fmt.Sprintf(`{"name":"client","version":"1.0.0","dependencies":{"leaf":%q}}`, selector))},
					{name: far, data: []byte(leaf)},
				}}}, tc.layers...)
				ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", layers))
				doc, output, code := ociTestScan(t, layout)
				if code != 0 {
					t.Fatalf("scan failed: %s", output)
				}
				ids := map[string]string{}
				for _, c := range doc.Components {
					_, p, _ := strings.Cut(c.Evidence[0].InputPath, "!/")
					ids[p] = c.ID
				}
				if ids[client] == "" || ids[far] == "" || tc.invalidPath != "" && ids[tc.invalidPath] != "" {
					t.Fatalf("wrong installed inventory: %v", ids)
				}
				wantCount := 0
				if tc.wantTarget != "" {
					wantCount = 1
				}
				count := 0
				for _, e := range doc.Edges {
					if e.From != ids[client] {
						continue
					}
					count++
					if tc.wantTarget == "" || e.To != ids[tc.wantTarget] || e.Kind != "depends_on" ||
						e.Condition != "" || e.Evidence.Pointer != "/dependencies/leaf" {
						t.Fatalf("unexpected dependency: %+v", e)
					}
				}
				if count != wantCount {
					t.Fatalf("unexpected dependency count: %d", count)
				}
				var invalidPath string
				for _, issue := range doc.Coverage.Issues {
					if issue.Code == "node_installed_metadata_invalid" {
						invalidPath = issue.Name
					}
				}
				if invalidPath != tc.invalidPath ||
					ociPnpmHasIssue(doc, "unresolved_dependency") != tc.wantUnresolved ||
					ociPnpmHasIssue(doc, "dependency_constraint_mismatch") != tc.wantMismatch {
					t.Fatalf("unexpected coverage issues: %+v", doc.Coverage.Issues)
				}
				checkImageExports(t, layout, doc)
			})
		}
	}
}

func TestOCINodeInstalledAncestorExports(t *testing.T) {
	const base = "app/node_modules/"
	const leaf = `{"name":"leaf","version":"1.0.0"}`
	const ancestorCondition = "resolution=ancestor_lookup"
	rootLeaf := ociTestEntry{name: base + "leaf/package.json", data: []byte(leaf)}
	cases := []struct {
		name, requester, clientName, target, condition string
		extra                                          []ociTestEntry
	}{
		{
			name: "scoped requester", requester: base + "@demo/client/package.json", clientName: "@demo/client",
			target: base + "leaf/package.json",
		},
		{
			name: "scope directory lookup", requester: base + "@demo/client/package.json", clientName: "@demo/client",
			target: base + "@demo/node_modules/leaf/package.json", condition: ancestorCondition,
			extra: []ociTestEntry{rootLeaf},
		},
		{
			name:       "nearest ancestor with duplicate identity",
			requester:  base + "owner/node_modules/client/package.json",
			clientName: "client",
			target:     base + "owner/node_modules/leaf/package.json",
			extra: []ociTestEntry{
				{name: base + "owner/package.json", data: []byte(`{"name":"owner","version":"1.0.0"}`)},
				rootLeaf,
			},
		},
		{
			name:       "unverified parent placement",
			requester:  base + "owner/node_modules/client/package.json",
			clientName: "client",
			target:     base + "leaf/package.json", condition: ancestorCondition,
		},
		{
			name: "different node_modules tree", requester: base + "@demo/client/package.json", clientName: "@demo/client",
			target: "node_modules/leaf/package.json", condition: ancestorCondition,
		},
		{
			name: "symlink target", requester: base + "@demo/client/package.json", clientName: "@demo/client",
			target: "elsewhere/node_modules/leaf/package.json", condition: ancestorCondition,
			extra: []ociTestEntry{{name: base + "leaf", typeflag: tar.TypeSymlink, linkname: "/elsewhere/node_modules/leaf"}},
		},
		{
			name: "symlink requester", requester: base + "@demo/client/package.json", clientName: "@demo/client",
			target: base + "leaf/package.json", condition: ancestorCondition,
			extra: []ociTestEntry{{name: base + "alias", typeflag: tar.TypeSymlink, linkname: "@demo/client"}},
		},
	}
	for _, tc := range cases {
		for _, selector := range []string{"1.0.0", "^1.0.0", "~1.0.0", "1", "*"} {
			t.Run(tc.name+"/"+selector, func(t *testing.T) {
				manifest := fmt.Sprintf(`{"name":%q,"version":"1.0.0","dependencies":{"leaf":%q}}`, tc.clientName, selector)
				entries := append([]ociTestEntry{
					{name: tc.requester, data: []byte(manifest)},
					{name: tc.target, data: []byte(leaf)},
				}, tc.extra...)
				layout := ociTestLayout(t)
				ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: entries}}))
				doc, output, code := ociTestScan(t, layout)
				if code != 0 {
					t.Fatalf("scan failed: %s", output)
				}
				ids := map[string]string{}
				for _, c := range doc.Components {
					_, p, _ := strings.Cut(c.Evidence[0].InputPath, "!/")
					ids[p] = c.ID
				}
				count := 0
				wantCondition := tc.condition
				if wantCondition != "" && selector != "1.0.0" && selector != "*" {
					wantCondition += " && constraint=(" + selector + ")"
				}
				for _, e := range doc.Edges {
					if e.From != ids[tc.requester] {
						continue
					}
					count++
					if e.To != ids[tc.target] || e.Kind != "depends_on" || e.Condition != wantCondition ||
						e.Evidence.Pointer != "/dependencies/leaf" {
						t.Fatalf("unexpected dependency: %+v", e)
					}
				}
				if count != 1 || ociPnpmHasIssue(doc, "node_resolution_unverified") != (tc.condition != "") {
					t.Fatalf("dependencies=%d, issues=%+v", count, doc.Coverage.Issues)
				}
				checkImageExports(t, layout, doc)
			})
		}
	}
}

// The closest package shadows matching versions further up the tree.
// A version conflict must not produce a manifest edge to either target.
func TestOCINodeInstalledRangeConflict(t *testing.T) {
	for _, tt := range []struct {
		spec, version string
		want          bool
	}{
		{"^1.2.0", "1.1.0", false},
		{"^1.2.0", "1.3.0-rc.1", false},
		{"^0.0.1", "0.0.2", false},
		{"~1.2.0", "1.3.0", false},
		{"1", "2.0.0", false},
		{"^2.0.0 || ~3.2.1", "3.2.5", true},
		{"^1.2.0", "1.2.0+build.2", true},
	} {
		t.Run(tt.spec+"_"+tt.version, func(t *testing.T) {
			layout := ociTestLayout(t)
			entries := []ociTestEntry{
				{name: "app/node_modules/consumer/package.json", data: []byte(fmt.Sprintf(`{"name":"consumer","version":"1.0.0","dependencies":{"leaf":%q}}`, tt.spec))},
				{name: "app/node_modules/consumer/node_modules/leaf/package.json", data: []byte(fmt.Sprintf(`{"name":"leaf","version":%q}`, tt.version))},
				{name: "app/node_modules/leaf/package.json", data: []byte(`{"name":"leaf","version":"1.2.1"}`)},
			}
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: entries}}))
			doc, output, code := ociTestScan(t, layout)
			if code != 0 || len(doc.Components) != 3 {
				t.Fatalf("scan failed: code=%d output=%s", code, output)
			}
			var consumer, leaf string
			for _, c := range doc.Components {
				if c.Name == "consumer" {
					consumer = c.ID
				}
				if c.Version == tt.version {
					leaf = c.ID
				}
			}
			linked := false
			for _, edge := range doc.Edges {
				if edge.From == consumer {
					if edge.To != leaf || edge.Condition != "constraint=("+tt.spec+")" {
						t.Fatalf("wrong version or constraint: %#v", edge)
					}
					linked = true
				}
			}
			if linked != tt.want || ociPnpmHasIssue(doc, "dependency_constraint_mismatch") == tt.want || ociPnpmHasIssue(doc, "dependency_constraint_unverified") {
				t.Fatalf("linked=%v issues=%v", linked, doc.Coverage.Issues)
			}
		})
	}
}
