package composer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiteralComposerConstraintsKeepUnsupportedFormsUnverified(t *testing.T) {
	for _, sample := range []struct {
		constraint, version string
		match, known        bool
	}{
		{"==9.9.9", "4.5.6", false, true}, {"1.2.3", "v1.2.3", true, true},
		{"= 1.2.3", "1.2.3.0", true, true}, {"1.2.3.1", "1.2.3", false, true},
		{"*", "dev-main", true, true}, {"^1.0", "2.0.0", true, false},
		{"1.2", "1.2.0", true, false}, {"1.2.3-beta.1", "1.2.3-beta.1", true, false},
		{"dev-main", "dev-main", true, false}, {"1.2.3 as 2.0.0", "1.2.3", true, false},
	} {
		match, known := literalConstraintMatch(sample.constraint, sample.version)
		if match != sample.match || known != sample.known {
			t.Fatalf("%q versus %q: got (%v,%v), want (%v,%v)", sample.constraint, sample.version, match, known, sample.match, sample.known)
		}
	}
}

func TestComposerContradictoryLockConstraintDoesNotCreateAnEdge(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "composer.lock")
	data := `{"packages":[{"name":"benchmark/core","version":"1.2.3","require":{"benchmark/leaf":"==9.9.9"}},{"name":"benchmark/leaf","version":"4.5.6"}],"packages-dev":[]}`
	if err := os.WriteFile(lock, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := Collect(lock, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 || len(doc.Edges) != 0 || doc.Coverage.GraphState != "partial" {
		t.Fatalf("literal mismatch became a valid graph: %#v", doc)
	}
	data = strings.Replace(data, "==9.9.9", "^4.0", 1)
	if err := os.WriteFile(lock, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err = Collect(lock, "test")
	if err != nil || len(doc.Edges) != 1 || doc.Edges[0].Condition != "" || doc.Coverage.GraphState != "partial" {
		t.Fatalf("declared range was dropped or its presence made conditional: %#v %v", doc, err)
	}
	found := false
	for _, issue := range doc.Coverage.Issues {
		found = found || issue.Code == "dependency_constraint_unverified"
	}
	if !found {
		t.Fatal("unsupported range was presented as verified")
	}
}

func TestComposerLockUsesTheCapabilityVersion(t *testing.T) {
	for _, tc := range []struct {
		requirement, replacement, want string
	}{
		{"1.0.0", "2.0.0", "benchmark/provider"},
		{"2.0.0", "2.0.0", "benchmark/fork"},
		{"8.0.0", "self.version", "benchmark/fork"},
		{"1.0.0", "self.version", "benchmark/provider"},
		{"1.0.0", "1.0.0", ""},
		{"1.0.0", "^1.0", ""},
	} {
		t.Run(tc.requirement+"/"+tc.replacement, func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "composer.lock")
			data := `{"packages":[
				{"name":"benchmark/core","version":"1.2.3","require":{"benchmark/api":"REQUIREMENT"}},
				{"name":"benchmark/provider","version":"9.0.0","provide":{"benchmark/api":"1.0.0"}},
				{"name":"benchmark/fork","version":"8.0.0","replace":{"benchmark/api":"REPLACEMENT"}}
			],"packages-dev":[]}`
			data = strings.NewReplacer("REQUIREMENT", tc.requirement, "REPLACEMENT", tc.replacement).Replace(data)
			if err := os.WriteFile(lock, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := Collect(lock, "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 3 {
				t.Fatalf("a virtual package became an inventory component: %#v", doc.Components)
			}
			if tc.want == "" {
				if len(doc.Edges) != 0 {
					t.Fatalf("ambiguous capability acquired an edge: %#v", doc.Edges)
				}
				return
			}
			for _, pkg := range doc.Components {
				if pkg.Name == tc.want && (len(doc.Edges) != 1 || doc.Edges[0].To != pkg.ID || doc.Edges[0].Kind != "depends_on") {
					t.Fatalf("expected an edge to %s: %#v", tc.want, doc.Edges)
				}
			}
		})
	}
}

func TestInstalledComposerDoesNotCompareVirtualCapabilityToProviderRelease(t *testing.T) {
	for _, virtual := range []bool{false, true} {
		name, provide := "benchmark/leaf", ""
		if virtual {
			name, provide = "benchmark/api", `,"provide":{"benchmark/api":"1.0.0"}`
		}
		data := `{"packages":[{"name":"benchmark/core","version":"1.2.3","require":{"` + name + `":"1.0.0"}},{"name":"benchmark/leaf","version":"9.0.0"` + provide + `}]}`
		doc, err := CollectInstalled([]byte(data), "image", "test", "app/vendor/composer/installed.json")
		if err != nil {
			t.Fatal(err)
		}
		var dependencies int
		var condition string
		for _, edge := range doc.Edges {
			if edge.Kind == "depends_on" {
				dependencies++
				condition = edge.Condition
			}
		}
		if virtual {
			if dependencies != 1 || !strings.Contains(condition, "provider=virtual") {
				t.Fatalf("provider release was mistaken for capability version: %#v", doc)
			}
		} else if dependencies != 0 || doc.Coverage.GraphState != "partial" {
			t.Fatalf("contradictory installed version was linked: %#v", doc)
		}
	}
}
