package nuget

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetsPreservesProjectOutgoingEdgesPerTarget(t *testing.T) {
	file := filepath.Join(t.TempDir(), "project.assets.json")
	data := `{"version":3,"targets":{"net8.0":{"Bridge/0.1.0":{"type":"project","dependencies":{"Tools":"5.0.0"}},"Tools/5.0.0":{"type":"package"}},"net9.0":{"Bridge/0.1.0":{"type":"project","dependencies":{"Tools":"6.0.0"}},"Tools/6.0.0":{"type":"package"}}},"projectFileDependencyGroups":{"net8.0":["Bridge >= 0.1.0"],"net9.0":["Bridge >= 0.1.0"]}}`
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := CollectAssets(file, "test")
	if err != nil || len(doc.Components) != 4 || len(doc.Edges) != 4 {
		t.Fatalf("lost project graph: %#v %v", doc, err)
	}
	platforms := map[string]string{}
	projects := map[string]bool{}
	for _, c := range doc.Components {
		platforms[c.ID] = c.Platform
		if c.Name == "Bridge" {
			projects[c.ID] = true
			if c.Kind != "application" || c.PURL != "" || c.Version != "0.1.0" || c.Evidence[0].InputDigest == "" {
				t.Fatalf("project was attributed to a feed: %#v", c)
			}
		}
	}
	for _, e := range doc.Edges {
		if e.From != "root" && (!projects[e.From] || platforms[e.From] != platforms[e.To]) {
			t.Fatalf("crossed framework/project edge: %#v", e)
		}
		if !strings.Contains(e.Condition, "tfm="+platforms[e.To]) {
			t.Fatal("lost target condition", e)
		}
	}
}

func TestAssetsDoesNotInventRootProjectReference(t *testing.T) {
	file := filepath.Join(t.TempDir(), "project.assets.json")
	data := `{"version":3,"targets":{"net8.0":{"Bridge/0.1.0":{"type":"project","dependencies":{"Tools":"5.0.0"}},"Tools/5.0.0":{"type":"package"}}},"projectFileDependencyGroups":{"net8.0":[]}}`
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := CollectAssets(file, "test")
	if err != nil || len(doc.Edges) != 1 || doc.Edges[0].From == "root" || doc.Coverage.GraphState != "partial" {
		t.Fatalf("invented a root reference: %#v %v", doc, err)
	}
}
