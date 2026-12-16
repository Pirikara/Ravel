package bun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func collectLock(t *testing.T, lock string) model.Document {
	t.Helper()
	file := filepath.Join(t.TempDir(), "bun.lock")
	if err := os.WriteFile(file, []byte(lock), 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := Collect(file, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestPlatformListsAndAlternatives(t *testing.T) {
	doc := collectLock(t, `{"lockfileVersion":1,"workspaces":{"":{"optionalDependencies":{"leaf":"1.0.0"}}},
 "packages":{"leaf":["leaf@1.0.0","",{"os":["!darwin","!win32",],"cpu":["arm64","x64"],"libc":"musl"}]}}`)
	const want = "!darwin,!win32/arm64,x64/musl"
	if len(doc.Components) != 1 || doc.Components[0].Platform != want || len(doc.Edges) != 1 || doc.Edges[0].Condition != "optional;platform="+want {
		t.Fatalf("lost platform condition: %+v", doc)
	}
}

func TestWorkspaceRootsAndCatalogs(t *testing.T) {
	doc := collectLock(t, `{"lockfileVersion":1,"workspaces":{
 "":{"dependencies":{"leaf":"catalog:"}},
 "packages/lib":{"name":"@demo/lib","version":"1.0.0","dependencies":{"leaf":"catalog:tools"}}
 },"catalog":{"leaf":"^1.0.0"},"catalogs":{"tools":{"leaf":"^2.0.0"}},
 "packages":{"@demo/lib":["@demo/lib@workspace:packages/lib"],"leaf":["leaf@1.0.1"],"@demo/lib/leaf":["leaf@2.0.1"],"isolated":["isolated@3.0.0"]}}`)
	ids := map[string]string{}
	for _, c := range doc.Components {
		ids[c.Version] = c.ID
		if c.Name == "@demo/lib" && (c.Kind != "application" || c.PURL != "") {
			t.Fatalf("workspace identity: %+v", c)
		}
	}
	want := map[string]string{"root": ids["1.0.1"], ids["1.0.0"]: ids["2.0.1"]}
	if len(ids) != 4 || len(doc.Edges) != 2 {
		t.Fatalf("unexpected graph: %+v", doc)
	}
	for _, e := range doc.Edges {
		if want[e.From] != e.To {
			t.Fatalf("wrong location: %+v", e)
		}
		if e.From != "root" && e.Evidence.Pointer != "/workspaces/packages~1lib/dependencies/leaf" {
			t.Fatalf("wrong workspace evidence: %+v", e)
		}
		delete(want, e.From)
	}
	orphans := 0
	for _, i := range doc.Coverage.Issues {
		switch i.Code {
		case "unreachable_graph":
			orphans++
			if i.Name != "isolated" {
				t.Fatalf("workspace dependency reported unreachable: %+v", i)
			}
		case "unresolved_dependency", "dependency_constraint_unverified":
			t.Fatalf("catalog not resolved: %+v", i)
		}
	}
	if orphans != 1 {
		t.Fatalf("missing isolated record warning: %+v", doc.Coverage)
	}
}

func TestWorkspacePathEvidence(t *testing.T) {
	for _, tc := range []struct {
		root, member string
		warnings     int
	}{
		{"packages/real", "../real", 0},
		{"./packages/real", "packages/real", 1},
		{"packages/other", "../absent", 2},
		{"/packages/real", "../real", 1},
	} {
		t.Run(tc.root+"-"+tc.member, func(t *testing.T) {
			doc := collectLock(t, `{"lockfileVersion":1,"workspaces":{
 "":{"dependencies":{"real":"workspace:`+tc.root+`"}},
 "packages/other":{"name":"other","dependencies":{"real":"workspace:`+tc.member+`"}},
 "packages/real":{"name":"real","version":"1.2.0"}},
 "packages":{"other":["other@workspace:packages/other"],"real":["real@workspace:packages/real"]}}`)
			ids := map[string]string{}
			for _, c := range doc.Components {
				ids[c.Name] = c.ID
			}
			got := map[string]string{}
			for _, edge := range doc.Edges {
				got[edge.From] = edge.To
			}
			if len(got) != 2 || got["root"] != ids["real"] || got[ids["other"]] != ids["real"] {
				t.Fatalf("unexpected workspace links: %+v", doc.Edges)
			}
			warnings := 0
			for _, issue := range doc.Coverage.Issues {
				if issue.Code == "dependency_constraint_unverified" && issue.Name == "real" {
					warnings++
				}
			}
			if warnings != tc.warnings {
				t.Fatalf("want %d unverified references, got %+v", tc.warnings, doc.Coverage)
			}
		})
	}
}

func TestWorkspaceCannotBindRegistryOrMismatchedMember(t *testing.T) {
	doc := collectLock(t, `{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"a":"workspace:*","b":"workspace:*"}},"libs/b":{"name":"other"}},
 "packages":{"a":["a@1.0.0"],"b":["b@workspace:libs/b"]}}`)
	if len(doc.Edges) != 0 || len(doc.Components) != 1 || doc.Coverage.GraphState != "partial" {
		t.Fatalf("invalid links: %+v", doc)
	}
}

func TestFlatOverrideRequiresVerifiedLockedTarget(t *testing.T) {
	for override, want := range map[string]int{`"catalog:"`: 2, `"^2"`: 2, `"^3"`: 1, `"latest"`: 1, `{"other":"2"}`: 1} {
		doc := collectLock(t, `{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"parent":"1.0.0"}}},
 "catalog":{"leaf":"2.0.0"},"overrides":{"leaf":`+override+`},
 "packages":{"parent":["parent@1.0.0","",{"dependencies":{"leaf":"1.0.0"},"peerDependencies":{"leaf":"^1"}}],"leaf":["leaf@2.0.0"]}}`)
		if len(doc.Edges) != want {
			t.Errorf("override %s: %+v", override, doc.Edges)
		}
	}
}

func TestPrereleaseOnAnotherMinorIsNotSelected(t *testing.T) {
	doc := collectLock(t, `{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"leaf":">= 1.2.0-alpha"}}},
    "packages":{"leaf":["leaf@1.3.0-alpha"]}}`)
	if len(doc.Components) != 1 || len(doc.Edges) != 0 || doc.Coverage.GraphState != "partial" {
		t.Fatalf("mismatched prerelease selected: %+v", doc)
	}
}
