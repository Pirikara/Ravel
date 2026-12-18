package report

import (
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestRevisionChangesKeepRelationships(t *testing.T) {
	makeDoc := func(id, version string) model.Document {
		return model.Document{
			Components:  []model.Component{{ID: id, Name: "demo", Kind: "package", Version: version, Evidence: []model.Evidence{{InputPath: "./app/go.mod", Collector: "go-manifest"}}}},
			Edges:       []model.Edge{{From: "root", To: id, Kind: "direct"}},
			Origins:     []model.Origin{{Occurrence: id, Kind: "git", SafeURL: "https://example.org/pkg", Revision: version}},
			Development: []model.Development{{Occurrence: id, SafeURL: "https://example.org/repo"}},
		}
	}
	before, after := makeDoc("a", "1"), makeDoc("b", "2")
	diff := CompareRevisions(before, after, Revisions{})
	if len(diff.ChangedComponents) != 1 || len(diff.AddedEdges)+len(diff.RemovedEdges)+len(diff.AddedDevelopment)+len(diff.RemovedDevelopment) != 0 ||
		len(diff.RemovedOrigins) != 1 || len(diff.AddedOrigins) != 1 || !strings.Contains(DiffText(diff), "https://example.org/pkg@2") {
		t.Fatalf("incorrect dependency changes: %s", DiffText(diff))
	}
	if after.Components[0].ID != "b" || after.Edges[0].To != "b" || after.Origins[0].Occurrence != "b" || after.Development[0].Occurrence != "b" {
		t.Fatal("comparison modified its inputs")
	}
	if ordinary := Compare(before, after); len(ordinary.ChangedComponents) != 0 || len(ordinary.AddedComponents) != 1 || len(ordinary.RemovedComponents) != 1 {
		t.Fatal("file comparisons must keep original occurrence IDs")
	}
}

func TestRevisionComparisonKeepsDistinctOccurrences(t *testing.T) {
	component := func(id, version, path, pointer string) model.Component {
		return model.Component{ID: id, Kind: "package", Name: "demo", Version: version, Evidence: []model.Evidence{{Collector: "npm-lock", InputPath: path, Pointer: pointer}}}
	}
	old := component("old", "1", "a/lock", "")
	for _, tc := range []struct {
		name          string
		before, after []model.Component
	}{
		{"different projects", []model.Component{old}, []model.Component{component("new", "2", "b/lock", "")}},
		{"duplicate coordinates", []model.Component{old, component("other", "3", "a/lock", "")}, []model.Component{component("new", "2", "a/lock", "")}},
		{"different placements", []model.Component{component("old", "1", "a/lock", "/packages/node_modules~1demo")}, []model.Component{component("new", "2", "a/lock", "/packages/node_modules~1parent~1node_modules~1demo")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := CompareRevisions(model.Document{Components: tc.before}, model.Document{Components: tc.after}, Revisions{})
			if len(d.ChangedComponents) != 0 || len(d.AddedComponents) != len(tc.after) || len(d.RemovedComponents) != len(tc.before) {
				t.Fatalf("incorrectly paired packages: %s", DiffText(d))
			}
		})
	}
}

func TestRevisionWorkspacePlacements(t *testing.T) {
	for _, collector := range []string{"npm-lock", "bun-lock"} {
		component := func(id, version, location string) model.Component {
			return model.Component{ID: id, Name: "leaf", Kind: "package", Version: version, Evidence: []model.Evidence{{Collector: collector, InputPath: "lock", Pointer: "/packages/" + location}}}
		}
		a := component("a", "1", "packages~1a~1node_modules~1leaf")
		b := component("b", "2", "packages~1b~1node_modules~1leaf")
		moved := CompareRevisions(model.Document{Components: []model.Component{a}}, model.Document{Components: []model.Component{b}}, Revisions{})
		if len(moved.ChangedComponents) != 0 || len(moved.AddedComponents) != 1 || len(moved.RemovedComponents) != 1 {
			t.Fatalf("%s: paired different workspaces", collector)
		}
		for _, version := range []string{"1", "2"} {
			b.Version = version
			before := model.Document{Components: []model.Component{a, b}, Edges: []model.Edge{{From: "root", To: a.ID, Kind: "direct"}}}
			after := model.Document{Components: []model.Component{a, b}, Edges: []model.Edge{{From: "root", To: b.ID, Kind: "direct"}}}
			d := CompareRevisions(before, after, Revisions{})
			if d.Endpoints["a"] == d.Endpoints["b"] || !strings.Contains(d.Endpoints["b"], "leaf@"+version) || (version == "1" && !strings.Contains(d.Endpoints["b"], b.Evidence[0].Pointer)) {
				t.Fatalf("%s: ambiguous labels: %s", collector, DiffText(d))
			}
		}
	}
}
