package quality

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/export"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
)

func sample(t *testing.T) model.Document {
	t.Helper()
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	d := common.NewDocument("package-lock.json", "sample", "npm", nil)
	d.Components = []model.Component{{ID: "one", Kind: "library", Name: "one", Version: "1.0.0", PURL: "pkg:npm/one@1.0.0", Evidence: []model.Evidence{}}}
	d.Edges = []model.Edge{{From: "root", To: "one", Kind: "direct"}}
	d.Coverage.GraphState, d.Coverage.OriginState = "complete_for_scope", "complete_for_scope"
	if err := sbommeta.Stamp(&d, "v0.1.3", "scan", nil, model.Contact{}, ""); err != nil {
		t.Fatal(err)
	}
	return d
}

func evaluate(t *testing.T, d any) Result {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(b, Profile)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func has(r Result, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestProfileThreeFormatsAndUnknownWarnings(t *testing.T) {
	d := sample(t)
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		var data []byte
		var err error
		switch format {
		case "ravel-json":
			data, err = json.Marshal(d)
		case "cyclonedx-json":
			data, err = export.CycloneDX(d)
		case "spdx-json":
			data, err = export.SPDX23(d)
		}
		if err != nil {
			t.Fatal(err)
		}
		r, err := Evaluate(data, Profile)
		if err != nil || !r.Passed || !r.SchemaValid || r.Format != format || !has(r, "component_hash_unknown") || !has(r, "component_license_unknown") || !has(r, "component_supplier_or_source_unknown") || !has(r, "document_creator_unknown") {
			t.Fatalf("%s: %+v %v", format, r, err)
		}
	}
}

func TestNativeProfileErrors(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		mutate     func(*model.Document)
	}{
		{"timestamp", "generation_timestamp_missing_or_invalid", func(d *model.Document) { d.Metadata.Timestamp = "" }},
		{"tool", "generator_missing", func(d *model.Document) { d.Metadata.Tool.Name = "" }},
		{"version", "generator_version_unknown", func(d *model.Document) { d.Metadata.Tool.Version = "" }},
		{"phase", "lifecycle_unknown", func(d *model.Document) { d.Metadata.Lifecycles = nil }},
		{"duplicate", "component_id_invalid", func(d *model.Document) { d.Components = append(d.Components, d.Components[0]) }},
		{"edge", "relationship_dangling", func(d *model.Document) { d.Edges[0].To = "missing" }},
		{"origin", "relationship_dangling", func(d *model.Document) { d.Origins = []model.Origin{{Occurrence: "missing"}} }},
		{"hash", "component_hash_invalid", func(d *model.Document) { d.Components[0].Hashes = []model.Hash{{Alg: "SHA-256", Content: "abcd"}} }},
		{"empty-hash", "component_hash_invalid", func(d *model.Document) { d.Components[0].Hashes = []model.Hash{{Alg: "SHA-256"}} }},
		{"purl", "purl_invalid", func(d *model.Document) { d.Components[0].PURL = "not a purl" }},
		{"author", "document_author_invalid", func(d *model.Document) { d.Metadata.Authors = []model.Contact{{Name: ""}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := sample(t)
			tc.mutate(&d)
			r := evaluate(t, d)
			if r.Passed || !has(r, tc.code) {
				t.Fatalf("%+v", r)
			}
		})
	}
	r := evaluate(t, map[string]any{"schemaVersion": "0.1", "project": "x"})
	if !has(r, "schema_invalid") {
		t.Fatalf("%+v", r)
	}
}

func TestSPDXMetadataConsistencyAndSourceMeaning(t *testing.T) {
	d := sample(t)
	d.Origins = []model.Origin{{Occurrence: "one", Kind: "declared_registry", SafeURL: "https://registry.npmjs.org", Status: "declared"}}
	b, err := export.SPDX23(d)
	if err != nil {
		t.Fatal(err)
	}
	var o object
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	r := evaluate(t, o)
	if !r.Passed || !has(r, "component_supplier_or_source_unknown") {
		t.Fatalf("registry counted as supplier/repository: %+v", r)
	}
	o["comment"] = strings.Replace(str(o["comment"]), "v0.1.3", "v9.0.0", 1)
	r = evaluate(t, o)
	if r.Passed || !has(r, "generation_metadata_inconsistent") {
		t.Fatalf("%+v", r)
	}
	delete(o, "comment")
	r = evaluate(t, o)
	if !r.Passed || !has(r, "lifecycle_unknown") || !has(r, "generator_version_unknown") {
		t.Fatalf("external SPDX: %+v", r)
	}
}

func TestSPDXPrimaryTargetsArePackages(t *testing.T) {
	b, err := export.SPDX23(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, refs := range [][]any{{"SPDXRef-DOCUMENT"}, {"SPDXRef-Root", "SPDXRef-Missing"}} {
		var o object
		if err := json.Unmarshal(b, &o); err != nil {
			t.Fatal(err)
		}
		o["documentDescribes"] = refs
		r := evaluate(t, o)
		if r.Passed || !has(r, "primary_component_dangling") {
			t.Fatalf("%+v", r)
		}
	}
}

func TestCycloneDXNestedComponentsAndServices(t *testing.T) {
	b, err := export.CycloneDX(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	var o object
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	obj(arr(o["components"])[0])["components"] = []any{object{"type": "library", "name": "child", "version": "1", "bom-ref": "child"}}
	o["services"] = []any{object{"name": "service", "bom-ref": "service"}}
	o["dependencies"] = []any{object{"ref": "one", "dependsOn": []any{"child", "service"}}}
	r := evaluate(t, o)
	if !r.Passed {
		t.Fatalf("%+v", r)
	}
	o["dependencies"] = []any{object{"ref": "one", "provides": []any{"absent"}}}
	r = evaluate(t, o)
	if r.Passed || !has(r, "relationship_dangling") {
		t.Fatalf("%+v", r)
	}
}

func TestFindingLimitStillCountsErrors(t *testing.T) {
	d := sample(t)
	for i := 0; i < 2100; i++ {
		d.Components = append(d.Components, model.Component{ID: "duplicate", Kind: "library", Name: "x", Version: "1"})
	}
	r := evaluate(t, d)
	if r.Passed || len(r.Findings) != 2000 || r.Truncated == 0 || r.Errors < 2099 {
		t.Fatalf("counts: errors=%d warnings=%d truncated=%d", r.Errors, r.Warnings, r.Truncated)
	}
}

func TestInvalidJSONAndUnsupportedInputs(t *testing.T) {
	for _, b := range []string{"{", "[]", `{} {}`} {
		if _, err := Evaluate([]byte(b), Profile); err == nil {
			t.Fatalf("accepted %s", b)
		}
	}
	if r, err := Evaluate([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`), Profile); err != nil || r.Passed || !has(r, "unsupported_format") {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Evaluate([]byte(`{}`), "typo"); err == nil {
		t.Fatal("accepted profile typo")
	}
}
