package export

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestConditionalExportsPreserveVariantRolesAndContainment(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	doc := model.Document{
		Project: "sample", Coverage: model.Coverage{GraphState: "complete_for_scope"},
		Components: []model.Component{{ID: "archive", Name: "archive"}, {ID: "a", Name: "core"}, {ID: "b", Name: "leaf"}},
		Edges: []model.Edge{
			{From: "archive", To: "a", Kind: "contains"},
			{From: "a", To: "b", Kind: "optional", Condition: "os=linux"},
			{From: "a", To: "b", Kind: "optional", Condition: "os=linux"},
			{From: "a", To: "b", Kind: "optional", Condition: "os=darwin"},
			{From: "a", To: "b", Kind: "requires", Condition: "os=linux"},
		},
	}
	cdx, err := CycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out bom
	if err := json.Unmarshal(cdx, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Compositions) != 2 ||
		out.Compositions[0].Aggregate != "incomplete" || !slices.Equal(out.Compositions[0].Dependencies, []string{"a"}) ||
		out.Compositions[1].Aggregate != "complete" || !slices.Equal(out.Compositions[1].Dependencies, []string{"archive", "b", "root"}) {
		t.Fatal("unexpected completeness", out.Compositions)
	}
	for _, d := range out.Dependencies {
		if d.Ref == "a" || len(d.DependsOn) != 0 {
			t.Fatal("conditional-only source became a leaf or an unconditional dependency", d)
		}
	}
	if len(out.Components) != 2 || len(out.Components[0].Components) != 1 || len(out.Components[0].Components[0].Properties) != 3 {
		t.Fatal("nested annotations lost or duplicated", string(cdx))
	}
	data, err := SPDX23(doc)
	if err != nil {
		t.Fatal(err)
	}
	var spdx spdxDocument
	if err := json.Unmarshal(data, &spdx); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, rel := range spdx.Relationships {
		counts[rel.Type]++
	}
	if len(spdx.Relationships) != 4 || counts["OTHER"] != 3 || counts["CONTAINS"] != 1 {
		t.Fatal(spdx.Relationships)
	}
	slices.Reverse(doc.Edges)
	reversed, err := CycloneDX(doc)
	if err != nil || !bytes.Equal(cdx, reversed) {
		t.Fatal("order-dependent CycloneDX", err)
	}
	reversed, err = SPDX23(doc)
	var other spdxDocument
	if err != nil || json.Unmarshal(reversed, &other) != nil || !slices.Equal(spdx.Relationships, other.Relationships) {
		t.Fatal("order-dependent SPDX relationships", err)
	}
}

func TestConditionalExportRejectsUnknownEndpoints(t *testing.T) {
	for _, edge := range []model.Edge{
		{From: "root", To: "absent", Kind: "direct", Condition: "optional"},
		{From: "absent", To: "root", Kind: "depends_on", Condition: "optional"},
	} {
		doc := model.Document{Project: "sample", Edges: []model.Edge{edge}}
		if _, err := CycloneDX(doc); err == nil {
			t.Fatal("accepted dangling CycloneDX annotation", edge)
		}
		if _, err := SPDX23(doc); err == nil {
			t.Fatal("accepted dangling SPDX relationship", edge)
		}
	}
}
