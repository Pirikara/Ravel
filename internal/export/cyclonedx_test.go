package export

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestCycloneDXDependencyTargetsAreUnique(t *testing.T) {
	doc := model.Document{
		Project: "workspace",
		Components: []model.Component{
			{ID: "app", Name: "app"},
			{ID: "ui-a", Name: "ui", Version: "1.0"},
			{ID: "ui-b", Name: "ui", Version: "1.0"},
			{ID: "optional", Name: "optional"},
		},
		Edges: []model.Edge{
			{From: "app", To: "ui-b", Kind: "depends_on"},
			{From: "app", To: "ui-a", Kind: "direct_dev"},
			{From: "app", To: "ui-a", Kind: "depends_on"},
			{From: "app", To: "ui-a", Kind: "peer_requirement", Condition: "peer"},
			{From: "app", To: "optional", Kind: "depends_on", Condition: "optional"},
		},
	}
	data, err := CycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	var got bom
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := []dependency{{Ref: "app", DependsOn: []string{"ui-a", "ui-b"}}}
	if !reflect.DeepEqual(got.Dependencies, want) {
		t.Fatalf("dependency targets: got %#v, want %#v", got.Dependencies, want)
	}
	if len(got.Components) != 4 || len(doc.Edges) != 5 {
		t.Fatal("component occurrences or native declaration roles were lost")
	}
}

func TestImageOccurrenceUsesTheInstalledFilesOwnDigest(t *testing.T) {
	ev := model.Evidence{InputPath: "oci:sha256:layer!/opt/tool/bin/rustc", InputDigest: "sha256:launcher"}
	c := model.Component{Context: "location=/opt/tool/bin/rustc;image=linux/arm64", Hashes: []model.Hash{{Alg: "SHA-256", Content: "launcher"}}, Evidence: []model.Evidence{ev}}
	if got := imageFileOccurrence(c); got == nil || len(got.Occurrences) != 1 || got.Occurrences[0].Location != "/opt/tool/bin/rustc" {
		t.Fatal(got)
	}
	c.Evidence[0].InputPath = "oci:sha256:layer!/opt/tool/manifest.toml"
	if imageFileOccurrence(c) != nil {
		t.Fatal("a metadata file is not the installed occurrence")
	}
	c.Evidence[0] = ev
	c.Hashes[0].Content = "other"
	if imageFileOccurrence(c) != nil {
		t.Fatal("mismatched file digest")
	}
}

func TestCycloneDXDependencyCoverage(t *testing.T) {
	for _, tt := range []struct {
		name, state, aggregate string
		knownLeaf              bool
	}{
		{"complete", "complete_for_scope", "complete", true},
		{"partial", "partial", "incomplete", false},
		{"unknown", "unknown", "unknown", false},
		{"legacy missing state", "", "unknown", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc := model.Document{
				Project: "sample", Coverage: model.Coverage{GraphState: tt.state},
				Components: []model.Component{{ID: "leaf", Name: "leaf"}},
				Edges:      []model.Edge{{From: "root", To: "leaf", Kind: "direct"}},
			}
			data, err := CycloneDX(doc)
			if err != nil {
				t.Fatal(err)
			}
			var out bom
			if err := json.Unmarshal(data, &out); err != nil {
				t.Fatal(err)
			}
			if len(out.Compositions) != 1 || out.Compositions[0].Aggregate != tt.aggregate ||
				!slices.Equal(out.Compositions[0].Dependencies, []string{"leaf", "root"}) {
				t.Fatalf("unexpected dependency coverage: %+v", out.Compositions)
			}
			if !slices.ContainsFunc(out.Dependencies, func(d dependency) bool {
				return d.Ref == "root" && slices.Equal(d.DependsOn, []string{"leaf"})
			}) {
				t.Fatalf("known dependency lost: %+v", out.Dependencies)
			}
			if seen := slices.ContainsFunc(out.Dependencies, func(d dependency) bool {
				return d.Ref == "leaf" && d.DependsOn != nil && len(d.DependsOn) == 0
			}); seen != tt.knownLeaf {
				t.Fatalf("explicit empty leaf: got %t, want %t", seen, tt.knownLeaf)
			}
		})
	}
}
