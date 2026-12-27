package npm

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerPlacementAndAbsence(t *testing.T) {
	for _, tc := range []struct {
		label, records, target string
		unresolved             bool
	}{
		{"missing", "", "", true},
		{"sibling", `,"node_modules/host":{"version":"1.0.0"}`, "/packages/node_modules~1host", false},
		{"private", `,"node_modules/plugin/node_modules/host":{"version":"1.0.0"}`, "", true},
		{"shadowed", `,"node_modules/plugin/node_modules/host":{"version":"1.0.0"},"node_modules/host":{"version":"1.0.0"}`, "", true},
		{"linked child", `,"node_modules/plugin/node_modules/host":{"link":true,"resolved":"apps/host"},"apps/host":{"name":"host","version":"1.0.0"}`, "", true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "package-lock.json")
			data := fmt.Sprintf(`{"lockfileVersion":3,"packages":{
				"":{"dependencies":{"plugin":"*"}},
				"node_modules/plugin":{"version":"1.0.0","peerDependencies":{"host":"*","absent":"*"},
				"peerDependenciesMeta":{"absent":{"optional":true}}}%s}}`, tc.records)
			if err := os.WriteFile(file, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			doc, err := Collect(file, "fixture")
			if err != nil {
				t.Fatal(err)
			}
			unresolved := false
			for _, issue := range doc.Coverage.Issues {
				if issue.Code == "unresolved_dependency" {
					if issue.Name != "host" {
						t.Fatal(issue)
					}
					unresolved = true
				}
			}
			if unresolved != tc.unresolved {
				t.Fatalf("unexpected issues: %v", doc.Coverage.Issues)
			}
			locations := map[string]string{}
			for _, c := range doc.Components {
				locations[c.ID] = c.Evidence[0].Pointer
			}
			target := ""
			for _, e := range doc.Edges {
				if e.Kind != "peer_requirement" {
					continue
				}
				if e.Condition != "peer_requirement" || target != "" || locations[e.To] == "" {
					t.Fatal(e)
				}
				target = locations[e.To]
			}
			if target != tc.target {
				t.Fatalf("got %q, want %q", target, tc.target)
			}
		})
	}
}
