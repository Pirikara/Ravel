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
			components := map[string]string{}
			for _, pkg := range doc.Components {
				components[pkg.Name] = pkg.ID
			}
			for _, name := range []string{"benchmark/core", "benchmark/provider", "benchmark/fork"} {
				if components[name] == "" {
					t.Fatalf("missing locked component %s: %#v", name, doc.Components)
				}
			}
			if tc.want == "" {
				if len(doc.Edges) != 0 {
					t.Fatalf("ambiguous capability acquired an edge: %#v", doc.Edges)
				}
				return
			}
			if len(doc.Edges) != 1 || doc.Edges[0].From != components["benchmark/core"] ||
				doc.Edges[0].To != components[tc.want] || doc.Edges[0].Kind != "depends_on" {
				t.Fatalf("expected an edge to %s: %#v", tc.want, doc.Edges)
			}
		})
	}
}

func TestComposerUnverifiedOfferPreservesDirectName(t *testing.T) {
	for _, requirement := range []string{"1.0.0", "^1.0"} {
		t.Run(requirement, func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "composer.lock")
			data := `{"packages":[
				{"name":"review/consumer","version":"1.0.0","require":{"review/api":"REQUIREMENT"}},
				{"name":"review/api","version":"1.0.0"},
				{"name":"review/alternate","version":"2.0.0","provide":{"review/api":"^2.0"}}
			],"packages-dev":[]}`
			if err := os.WriteFile(lock, []byte(strings.Replace(data, "REQUIREMENT", requirement, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := Collect(lock, "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Edges) != 1 || doc.Edges[0].Kind != "depends_on" {
				t.Fatalf("lost the locked direct-name match: %#v", doc.Edges)
			}
			foundTarget := false
			for _, pkg := range doc.Components {
				foundTarget = foundTarget || pkg.ID == doc.Edges[0].To && pkg.Name == "review/api"
			}
			if !foundTarget {
				t.Fatalf("wrong dependency target: %#v", doc.Edges)
			}
			for _, issue := range doc.Coverage.Issues {
				if issue.Code == "dependency_constraint_unverified" && issue.Name == "review/api" {
					return
				}
			}
			t.Fatal("lost the diagnostic for the unsupported capability constraint")
		})
	}
}

func TestComposerSelfProvidedCapabilityOnlyLinksTheRoot(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "composer.lock")
	data := `{"packages":[{"name":"review/provider","version":"1.0.0","require":{"review/api":"1.0.0"},"provide":{"review/api":"self.version"}}],"packages-dev":[]}`
	if err := os.WriteFile(lock, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "composer.json"), []byte(`{"name":"review/project","require":{"review/api":"1.0.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := Collect(lock, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || len(doc.Edges) != 1 || doc.Edges[0].From != "root" ||
		doc.Edges[0].To != doc.Components[0].ID || doc.Edges[0].Kind != "direct" {
		t.Fatalf("unexpected graph for a self-provided requirement: %#v", doc.Edges)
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
