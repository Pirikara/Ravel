package python

import (
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
)

func TestInstalledDependencyLinkLimitKeepsInventory(t *testing.T) {
	doc := common.NewDocument("environment", "fixture", "python-installed", nil)
	var records []InstalledRecord
	for _, name := range []string{"first", "second", "third"} {
		data := []byte("Metadata-Version: 2.3\nName: " + name + "\nVersion: 1.0\nRequires-Dist: first\nRequires-Dist: second\nRequires-Dist: third\n")
		path := "env/site-packages/" + name + "-1.0.dist-info/METADATA"
		installed, err := CollectInstalledMetadata(data, path, "fixture", path)
		if err != nil {
			t.Fatal(err)
		}
		doc.Components = append(doc.Components, installed.Components...)
		records = append(records, InstalledRecord{Component: installed.Components[0], Metadata: data, MetadataPath: path})
	}
	linkInstalledRequirements(&doc, records, 2)
	if len(doc.Components) != 3 || len(doc.Edges) != 2 || doc.Coverage.GraphState != "partial" {
		t.Fatalf("bounded graph lost inventory or claimed completeness: %#v", doc)
	}
	if len(doc.Coverage.Issues) != 1 || doc.Coverage.Issues[0].Code != "python_dependency_graph_limited" {
		t.Fatal("graph limit not reported")
	}
}
