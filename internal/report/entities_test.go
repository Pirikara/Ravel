package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestEntityDiffValuesAndEvidence(t *testing.T) {
	for _, target := range []string{"root", "component"} {
		for _, role := range []string{"supplier", "manufacturer"} {
			for _, change := range []string{"name", "url", "basis", "added", "removed", "evidence"} {
				t.Run(target+"/"+role+"/"+change, func(t *testing.T) {
					beforeEntity := &model.EntityAssertion{Name: "Original Co", URL: "https://original.example.test", Basis: "operator_declared", Evidence: []model.Evidence{{InputPath: "metadata.json", InputDigest: "sha256:original"}}}
					copy := *beforeEntity
					afterEntity := &copy
					switch change {
					case "name":
						afterEntity.Name = "Revised Co"
					case "url":
						afterEntity.URL = "https://revised.example.test"
					case "basis":
						afterEntity.Basis = "package_metadata"
					case "added":
						beforeEntity = nil
					case "removed":
						afterEntity = nil
					case "evidence":
						afterEntity.Evidence = []model.Evidence{{InputPath: "moved.json", InputDigest: "sha256:reformatted", Pointer: "/components/1", Line: 12, Method: "operator-declaration"}}
					}
					makeDoc := func(entity *model.EntityAssertion) model.Document {
						d := model.Document{Root: &model.ProjectIdentity{Name: "app", Version: "1"}, Components: []model.Component{{ID: "package", Name: "lib", Version: "1"}}}
						if target == "root" {
							if role == "supplier" {
								d.Root.Supplier = entity
							} else {
								d.Root.Manufacturer = entity
							}
						} else {
							if role == "supplier" {
								d.Components[0].Supplier = entity
							} else {
								d.Components[0].Manufacturer = entity
							}
						}
						return d
					}
					a, b := makeDoc(beforeEntity), makeDoc(afterEntity)
					originalA, _ := json.Marshal(a)
					originalB, _ := json.Marshal(b)
					diff := Compare(a, b)
					changed := diff.RootChange != nil || len(diff.ChangedComponents) > 0
					if changed != (change != "evidence") {
						t.Fatalf("change=%s root=%+v components=%+v", change, diff.RootChange, diff.ChangedComponents)
					}
					if changed && !strings.Contains(DiffText(diff), "  "+role+": ") {
						t.Fatal("human report omitted changed organization role")
					}
					currentA, _ := json.Marshal(a)
					currentB, _ := json.Marshal(b)
					if string(originalA) != string(currentA) || string(originalB) != string(currentB) {
						t.Fatal("comparison mutated original assertions or evidence")
					}
				})
			}
		}
	}
}
