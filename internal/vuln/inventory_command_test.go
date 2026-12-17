package vuln

import (
	"github.com/Pirikara/Ravel/internal/model"
	"testing"
)

func TestCommandReleaseIsNotAModuleVersion(t *testing.T) {
	doc := model.Document{Components: []model.Component{
		{ID: "app", Kind: "application", Name: "cli", Version: "v2.4.8", PURL: "pkg:golang/example.org/suite", Evidence: []model.Evidence{{Collector: "go-buildinfo", Method: "embedded-command-version"}}},
		{ID: "module", Kind: "application", Name: "other", Version: "v1.2.3", PURL: "pkg:golang/example.org/other@v1.2.3"},
	}}
	items, err := inventory(doc, nil)
	if err != nil || len(items) != 2 || doc.Components[0].Version != "v2.4.8" {
		t.Fatalf("%v %+v", err, items)
	}
	for _, item := range items {
		if item.Version != map[string]string{"app": "", "module": "v1.2.3"}[item.ID] {
			t.Fatal(item)
		}
	}
}
