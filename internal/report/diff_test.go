package report

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestCompareRootIdentity(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after *model.ProjectIdentity
		text          string
	}{
		{"added", nil, &model.ProjectIdentity{Name: "app", Version: "1.0.0"}, "+ application app@1.0.0"},
		{"removed", &model.ProjectIdentity{Name: "app"}, nil, "- application app"},
		{"version", &model.ProjectIdentity{Name: "app", Version: "1.0.0"}, &model.ProjectIdentity{Name: "app", Version: "2.0.0"}, "~ application app@1.0.0 -> app@2.0.0"},
		{"name", &model.ProjectIdentity{Name: "old"}, &model.ProjectIdentity{Name: "new"}, "~ application old -> new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diff := Compare(model.Document{Root: tc.before}, model.Document{Root: tc.after})
			if diff.RootChange == nil || diff.RootChange.Before != tc.before || diff.RootChange.After != tc.after || !strings.Contains(DiffText(diff), tc.text) {
				t.Fatalf("root identity change lost: %+v\n%s", diff, DiffText(diff))
			}
		})
	}
	before := model.Document{Root: &model.ProjectIdentity{Name: "app", Version: "1.0.0", Evidence: model.Evidence{InputPath: "old/package.json", InputDigest: "old"}}}
	after := model.Document{Root: &model.ProjectIdentity{Name: "app", Version: "1.0.0", Evidence: model.Evidence{InputPath: "new/package.json", InputDigest: "new"}}}
	if diff := Compare(before, after); diff.RootChange != nil {
		t.Fatalf("evidence-only root change was reported: %+v", diff)
	}
}

func TestCompareRuntimeSemantics(t *testing.T) {
	base := model.VersionRequirement{Name: "node", Requirement: "22.0.0", Relation: "selection", Scope: "app"}
	for _, tc := range []struct {
		name   string
		change func(*model.VersionRequirement)
	}{
		{"name", func(r *model.VersionRequirement) { r.Name = "python" }},
		{"version", func(r *model.VersionRequirement) { r.Requirement = "24.0.0" }},
		{"relation", func(r *model.VersionRequirement) { r.Relation = "minimum" }},
		{"scope", func(r *model.VersionRequirement) { r.Scope = "other" }},
		{"policy", func(r *model.VersionRequirement) { r.Policy = "latestFeature" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := base
			tc.change(&next)
			diff := Compare(model.Document{Runtimes: []model.VersionRequirement{base}}, model.Document{Runtimes: []model.VersionRequirement{next}})
			if len(diff.AddedRuntimes) != 1 || !reflect.DeepEqual(diff.AddedRuntimes[0], next) || len(diff.RemovedRuntimes) != 1 || !reflect.DeepEqual(diff.RemovedRuntimes[0], base) {
				t.Fatalf("runtime semantic change lost: %+v", diff)
			}
			text := DiffText(diff)
			if !strings.Contains(text, "- runtime node selection \"22.0.0\" [app]") || !strings.Contains(text, "+ runtime "+runtimeLabel(next)) {
				t.Fatal(text)
			}
		})
	}
	withEvidence := base
	withEvidence.Evidence = model.Evidence{InputPath: "moved/.node-version", InputDigest: "new", Line: 4}
	diff := Compare(model.Document{Runtimes: []model.VersionRequirement{base, base}}, model.Document{Runtimes: []model.VersionRequirement{withEvidence}})
	if len(diff.AddedRuntimes)+len(diff.RemovedRuntimes) != 0 {
		t.Fatalf("duplicate declarations or evidence changes became semantic changes: %+v", diff)
	}
}

func TestCompareRuntimeOrderAndPresence(t *testing.T) {
	node := model.VersionRequirement{Name: "node", Relation: "selection", Requirement: "24", Scope: "app"}
	python := model.VersionRequirement{Name: "python", Relation: "minimum", Requirement: "3.13", Scope: "app"}
	a := model.Document{Runtimes: []model.VersionRequirement{node, python}}
	b := model.Document{Runtimes: []model.VersionRequirement{python, node}}
	first, _ := json.Marshal(Compare(model.Document{}, a))
	second, _ := json.Marshal(Compare(model.Document{}, b))
	if string(first) != string(second) {
		t.Fatalf("runtime diff is order-dependent:\n%s\n%s", first, second)
	}
	if diff := Compare(a, b); len(diff.AddedRuntimes)+len(diff.RemovedRuntimes) != 0 {
		t.Fatalf("reordered declarations became changes: %+v", diff)
	}
	if diff := Compare(a, model.Document{}); len(diff.RemovedRuntimes) != 2 || len(diff.AddedRuntimes) != 0 {
		t.Fatalf("runtime removals lost: %+v", diff)
	}
}

func TestCompareOriginVCSType(t *testing.T) {
	origin := model.Origin{Occurrence: "p", Kind: "vcs", SafeURL: "https://code.example.test/demo", VCSType: "git"}
	before := model.Document{Origins: []model.Origin{origin}}
	origin.VCSType = "hg"
	diff := Compare(before, model.Document{Origins: []model.Origin{origin}})
	if len(diff.AddedOrigins) != 1 || diff.AddedOrigins[0].VCSType != "hg" || len(diff.RemovedOrigins) != 1 || diff.RemovedOrigins[0].VCSType != "git" {
		t.Fatalf("VCS type change lost: %+v", diff)
	}
}

func TestToolRequirementDiff(t *testing.T) {
	a := model.VersionRequirement{Name: "sample-tool", Scope: "app", Requirement: "1", Relation: "selection"}
	b := a
	b.Requirement = "2"
	d := Compare(model.Document{Tools: []model.VersionRequirement{a}}, model.Document{Tools: []model.VersionRequirement{b}})
	if len(d.AddedTools) != 1 || len(d.RemovedTools) != 1 || len(d.AddedRuntimes)+len(d.RemovedRuntimes) != 0 || !strings.Contains(DiffText(d), `+ tool sample-tool selection "2" [app]`) {
		t.Fatalf("%+v", d)
	}
}

func TestToolSourceDiff(t *testing.T) {
	doc := func(repo, pointer string) model.Document {
		return model.Document{Tools: []model.VersionRequirement{{Name: "tool", Requirement: "1", Sources: []model.ToolSource{{Kind: "repository", SafeURL: repo, Status: "registry_metadata_candidate", Pointer: pointer, Evidence: &model.Evidence{InputDigest: pointer}}}}}}
	}
	old := doc("https://example.com/one", "old")
	if diff := Compare(old, doc("https://example.com/one", "new")); len(diff.AddedTools)+len(diff.RemovedTools) != 0 || old.Tools[0].Sources[0].Pointer != "old" {
		t.Fatal(diff)
	}
	diff := Compare(old, doc("https://example.com/two", "new"))
	if len(diff.AddedTools) != 1 || len(diff.RemovedTools) != 1 || !strings.Contains(DiffText(diff), "https://example.com/two") {
		t.Fatal(diff)
	}
}
