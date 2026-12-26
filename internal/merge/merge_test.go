package merge

import (
	"reflect"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

func TestDocumentsRetainLifecycleAndEntityProvenance(t *testing.T) {
	first := common.NewDocument("source.lock", "source", "npm", nil)
	first.Metadata.Timestamp = "2026-11-30T00:00:00Z"
	first.Metadata.Tool = model.ToolIdentity{Name: "Ravel", Version: "v0.1.2"}
	first.Metadata.Authors = []model.Contact{{Name: "Source Author"}}
	first.Root = &model.ProjectIdentity{Name: "app", Supplier: &model.EntityAssertion{Name: "App Supplier", Basis: "operator_declared"}}
	second := common.NewDocument("artifact.whl", "artifact", "python-wheel", nil)
	second.Components = []model.Component{{ID: "wheel", Name: "wheel", Manufacturer: &model.EntityAssertion{Name: "Wheel Maker", Basis: "operator_declared"}}}
	doc, err := Documents("combined", []model.Document{first, second})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(doc.Metadata.Lifecycles, []string{"post-build", "pre-build"}) || doc.Metadata.Timestamp != "" || doc.Metadata.Tool.Name != "" || len(doc.Metadata.Authors) != 0 || len(doc.Metadata.Previous) != 1 || doc.Metadata.Previous[0].Authors[0].Name != "Source Author" {
		t.Fatalf("metadata: %+v", doc.Metadata)
	}
	byName := map[string]model.Component{}
	for _, c := range doc.Components {
		byName[c.Name] = c
	}
	if len(doc.Components) != 2 || byName["app"].Supplier == nil || byName["app"].Supplier.Name != "App Supplier" || byName["wheel"].Manufacturer == nil || byName["wheel"].Manufacturer.Name != "Wheel Maker" {
		t.Fatalf("entities: %+v", doc.Components)
	}
}

func TestDocumentsValidateOfficialNpmTarballAgainstPackage(t *testing.T) {
	for _, test := range []struct {
		name, version, url string
		valid              bool
	}{
		{"js-tokens", "4.0.0", "https://registry.npmjs.org/js-tokens/-/js-tokens-4.0.0.tgz", true},
		{"@octokit/auth-token", "4.0.0", "https://registry.npmjs.org/@octokit/auth-token/-/auth-token-4.0.0.tgz", true},
		{"js-tokens", "4.0.0", "https://registry.npmjs.org/js-tokens/-/js-tokens-9.0.0.tgz", false},
		{"js-tokens", "4.0.0", "https://user:secret@registry.npmjs.org/js-tokens/-/js-tokens-4.0.0.tgz", false},
		{"js-tokens", "4.0.0", "https://example.test/js-tokens/-/js-tokens-4.0.0.tgz", false},
	} {
		t.Run(test.name+" "+test.url, func(t *testing.T) {
			first := common.NewDocument("npm.lock", "npm", "npm", nil)
			first.Components = []model.Component{{ID: "package", Kind: "package", Name: test.name, Version: test.version}}
			first.Origins = []model.Origin{{Occurrence: "package", SafeURL: test.url}}
			second := common.NewDocument("composer.lock", "composer", "composer", nil)
			merged, err := Documents("mixed", []model.Document{first, second})
			if (err == nil) != test.valid {
				t.Fatalf("merge URL validation: err=%v", err)
			}
			if test.valid && (len(merged.Origins) != 1 || merged.Origins[0].SafeURL != test.url) {
				t.Fatalf("validated origin lost: %#v", merged.Origins)
			}
		})
	}
}

func TestSnapshotBindsCoverageToNewOccurrenceIDs(t *testing.T) {
	input := common.NewDocument("test.lock", "app", "npm", nil)
	input.Components = []model.Component{{ID: "npm:leaf", Name: "leaf", Kind: "package"}}
	input.Coverage.Issues = []model.Issue{
		{Code: "source_unresolved", Name: "npm:leaf"},
		{Code: "purl_source_ambiguous", Name: "leaf", Scope: "npm:leaf"},
	}
	for range 2 {
		doc, err := Snapshot("combined", []model.Document{input})
		if err != nil {
			t.Fatal(err)
		}
		id := doc.Components[0].ID
		want := []model.Issue{
			{Code: "purl_source_ambiguous", Name: "leaf", Scope: id},
			{Code: "source_unresolved", Name: id, Scope: "test.lock"},
		}
		if !reflect.DeepEqual(doc.Coverage.Issues, want) || doc.Coverage.Inputs[0].Issues[0].Name != "npm:leaf" {
			t.Fatalf("coverage: %+v", doc.Coverage)
		}
		input = doc
	}
}

func TestSnapshotsSurviveMerge(t *testing.T) {
	first := common.NewDocument("status", "a", "dpkg", nil)
	second := common.NewDocument("status", "b", "dpkg", nil)
	a := model.InputSnapshot{Kind: "dpkg-status-file", Path: "status", Digest: "first"}
	b := model.InputSnapshot{Kind: "dpkg-status-file", Path: "status", Digest: "second"}
	first.InputSnapshots, second.InputSnapshots = []model.InputSnapshot{a}, []model.InputSnapshot{b}
	doc, err := Documents("group", []model.Document{first, second})
	if err != nil || !reflect.DeepEqual(doc.InputSnapshots, []model.InputSnapshot{a, b}) {
		t.Fatalf("unexpected snapshots: %v %v", doc.InputSnapshots, err)
	}
}

func TestChartRegistrySurvivesRepositoryMerge(t *testing.T) {
	chart := common.NewDocument("Chart.lock", "chart", "helm", nil)
	chart.Components = []model.Component{{ID: "pear", Kind: "package", Name: "pear", Version: "1.2.3"}}
	const registry = "oci://charts.example/orchard"
	chart.Origins = []model.Origin{{Occurrence: "pear", Kind: "declared_registry", SafeURL: registry}}
	other := common.NewDocument("go.mod", "app", "go", nil)
	for _, merge := range []func(string, []model.Document) (model.Document, error){Documents, Snapshot} {
		doc, err := merge("repo", []model.Document{chart, other})
		if err != nil || len(doc.Origins) != 1 || doc.Origins[0].SafeURL != registry ||
			doc.Origins[0].Occurrence != doc.Components[0].ID {
			t.Fatalf("chart registry lost: %+v %v", doc.Origins, err)
		}
	}
	chart.Origins[0].Kind = "download_url"
	if _, err := Snapshot("repo", []model.Document{chart, other}); err == nil {
		t.Fatal("accepted a registry as a download origin")
	}
}
