package quality

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/export"
	"github.com/Pirikara/Ravel/internal/model"
)

func standardSample(t *testing.T, format string, doc model.Document) object {
	t.Helper()
	var b []byte
	var err error
	if format == "cyclonedx-json" {
		b, err = export.CycloneDX(doc)
	} else {
		b, err = export.SPDX23(doc)
	}
	if err != nil {
		t.Fatal(err)
	}
	var o object
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestPrimaryComponentUsesAttributeChecks(t *testing.T) {
	for _, location := range []string{"primary", "inventory"} {
		for _, tc := range []struct {
			name, field, code string
			value             any
		}{
			{"purl", "purl", "purl_invalid", "invalid-purl"},
			{"hash", "hashes", "component_hash_invalid", []any{object{"alg": "SHA-256", "content": strings.Repeat("a", 32)}}},
		} {
			t.Run(location+"/"+tc.name, func(t *testing.T) {
				o := standardSample(t, "cyclonedx-json", sample(t))
				path := "/metadata/component"
				c := obj(obj(o["metadata"])["component"])
				if location == "inventory" {
					c = obj(arr(o["components"])[0])
					path = "/components/0"
				}
				c[tc.field] = tc.value
				r := evaluate(t, o)
				if !r.SchemaValid || r.Passed || !has(r, tc.code) {
					t.Fatalf("%+v", r)
				}
				found := false
				for _, f := range r.Findings {
					found = found || f.Code == tc.code && f.Path == path
				}
				if !found {
					t.Fatalf("incorrect finding path: %+v", r)
				}
			})
		}
	}
	// A primary scope label must not hide an empty inventory or count as its
	// own duplicate. Nested inventory remains independently indexed.
	o := standardSample(t, "cyclonedx-json", sample(t))
	o["components"] = []any{}
	o["dependencies"] = []any{}
	r := evaluate(t, o)
	if !r.Passed || !has(r, "empty_inventory") {
		t.Fatalf("%+v", r)
	}
	obj(obj(o["metadata"])["component"])["components"] = []any{object{"type": "library", "name": "nested", "version": "1", "bom-ref": "nested"}}
	o["dependencies"] = []any{object{"ref": "root", "dependsOn": []any{"nested"}}}
	r = evaluate(t, o)
	if !r.Passed || has(r, "empty_inventory") {
		t.Fatalf("%+v", r)
	}
}

func TestSPDXPrimaryRelationshipDirections(t *testing.T) {
	for _, direction := range []string{"DESCRIBES", "DESCRIBED_BY"} {
		for _, kind := range []string{"valid", "dangling", "not-document", "mixed-file"} {
			t.Run(direction+"/"+kind, func(t *testing.T) {
				o := standardSample(t, "spdx-json", sample(t))
				delete(o, "documentDescribes")
				root := "SPDXRef-Root"
				if kind == "dangling" {
					root = "SPDXRef-Missing"
				}
				document := str(o["SPDXID"])
				if kind == "not-document" {
					document = root
				}
				rel := func(target string) object {
					if direction == "DESCRIBES" {
						return object{"spdxElementId": document, "relationshipType": direction, "relatedSpdxElement": target}
					}
					return object{"spdxElementId": target, "relationshipType": direction, "relatedSpdxElement": document}
				}
				o["relationships"] = []any{rel(root)}
				if kind == "mixed-file" {
					o["files"] = []any{object{"SPDXID": "SPDXRef-File", "fileName": "README", "checksums": []any{object{"algorithm": "SHA256", "checksumValue": strings.Repeat("a", 64)}}, "licenseConcluded": "NOASSERTION", "licenseInfoInFiles": []any{"NOASSERTION"}, "copyrightText": "NOASSERTION"}}
					o["relationships"] = []any{rel("SPDXRef-File"), rel(root)}
				}
				r := evaluate(t, o)
				want := kind == "valid" || kind == "mixed-file"
				if !r.SchemaValid || r.Passed != want {
					t.Fatalf("%+v", r)
				}
			})
		}
	}
}

func TestSPDXGenerationCreatorConsistency(t *testing.T) {
	for _, change := range []string{"none", "reordered", "equivalent-time", "additional", "author", "email", "organization", "missing-author", "missing-organization", "missing-tool", "invalid-annotation"} {
		t.Run(change, func(t *testing.T) {
			d := sample(t)
			d.Metadata.Authors = []model.Contact{{Name: "Primary Author", Email: "primary@example.test"}, {Name: "Other Author"}}
			d.Metadata.Organization = "Example Co"
			o := standardSample(t, "spdx-json", d)
			creation := obj(o["creationInfo"])
			creators := arr(creation["creators"])
			switch change {
			case "reordered":
				creators = []any{creators[3], creators[2], creators[1], creators[0]}
			case "equivalent-time":
				creation["created"] = "2023-11-14T22:13:20+00:00"
			case "additional":
				creators = append(creators, "Person: Post Processor")
			case "author":
				creators[1] = "Person: Different Author (primary@example.test)"
			case "email":
				creators[1] = "Person: Primary Author (other@example.test)"
			case "organization":
				creators[3] = "Organization: Different Co"
			case "missing-author":
				creators = append(creators[:1], creators[2:]...)
			case "missing-organization":
				creators = creators[:3]
			case "missing-tool":
				creators = creators[1:]
			case "invalid-annotation":
				o["comment"] = `Ravel generation metadata: {"authors":[1]}`
			}
			creation["creators"] = creators
			r := evaluate(t, o)
			want := change == "none" || change == "reordered" || change == "equivalent-time" || change == "additional"
			if !r.SchemaValid || r.Passed != want {
				t.Fatalf("%+v", r)
			}
			if change == "additional" && !has(r, "generation_creators_additional") {
				t.Fatal("additional creator was not reported")
			}
			if !want && !has(r, "generation_metadata_inconsistent") && !has(r, "generation_metadata_invalid") {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestSPDXCreatorEmailsAddedToBareNames(t *testing.T) {
	d := sample(t)
	d.Metadata.Authors = []model.Contact{{Name: "Author (team)"}}
	d.Metadata.Organization = "Example Co"
	o := standardSample(t, "spdx-json", d)
	creation := obj(o["creationInfo"])
	creation["creators"] = []any{"Tool: Ravel-v0.1.3", "Person: Author (team) (author@example.test)", "Organization: Example Co (org@example.test)"}
	if r := evaluate(t, o); !r.Passed || has(r, "generation_creators_additional") {
		t.Fatalf("%+v", r)
	}
}
