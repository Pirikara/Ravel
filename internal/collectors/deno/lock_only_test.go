package deno

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStandaloneLockRetainsResolutionRecordsAcrossVersions(t *testing.T) {
	for _, lock := range []string{
		`{"version":"2","npm":{"specifiers":{"parent@^1":"parent@1.0.0"},"packages":{"parent@1.0.0":{"dependencies":{"child":"child@2.0.0"}},"child@2.0.0":{"dependencies":{}}}}}`,
		`{"version":"3","packages":{"specifiers":{"npm:parent@^1":"npm:parent@1.0.0"},"npm":{"parent@1.0.0":{"dependencies":{"child":"npm:child@2.0.0"}},"child@2.0.0":{"dependencies":{}}}}}`,
		`{"version":"4","npm":{"parent@1.0.0":{"dependencies":["child@2.0.0"]},"child@2.0.0":{}}}`,
		`{"version":"5","npm":{"parent@1.0.0":{"dependencies":["child@2.0.0"]},"child@2.0.0":{}}}`,
	} {
		root := t.TempDir()
		file := filepath.Join(root, "deno.lock")
		if err := os.WriteFile(file, []byte(lock), 0600); err != nil {
			t.Fatal(err)
		}
		doc, err := Collect(file, "sample")
		if err != nil || len(doc.Components) != 2 || len(doc.Edges) != 1 || doc.Coverage.GraphState != "partial" {
			t.Fatalf("standalone resolution records lost: %v %#v", err, doc)
		}
		byID := map[string]string{}
		for _, component := range doc.Components {
			byID[component.ID] = component.Name + "@" + component.Version
			if component.Context != "reachability=unknown" || len(component.Evidence) == 0 || component.Evidence[0].InputDigest == "" {
				t.Fatal("unknown reachability or evidence lost", component)
			}
		}
		if byID[doc.Edges[0].From] != "parent@1.0.0" || byID[doc.Edges[0].To] != "child@2.0.0" {
			t.Fatal("application edge invented or declared edge lost", doc.Edges)
		}
	}
}

func TestStandaloneFallbackDoesNotOverrideProjectEvidence(t *testing.T) {
	const lock = `{"version":"4","specifiers":{"npm:used@^1":"1.0.0"},"npm":{"used@1.0.0":{},"unused@2.0.0":{}}}`
	for _, sample := range []struct {
		name, content string
		want          int
	}{
		{"main.ts", `import "npm:used@^1";`, 1},
		{"deno.json", `{"imports":{"used":"npm:used@^1"}}`, 1},
		{"package.json", `{"dependencies":{"used":"^1"}}`, 1},
		{"main.ts", `export const unusedDependencies = true;`, 0},
		{"deno.json", `{}`, 0},
		{"package.json", `{}`, 0},
		{"main.ts", `import {`, 0},
	} {
		t.Run(sample.name+sample.content, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, "deno.lock")
			if err := os.WriteFile(file, []byte(lock), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, sample.name), []byte(sample.content), 0600); err != nil {
				t.Fatal(err)
			}
			doc, err := Collect(file, "sample")
			if err != nil || len(doc.Components) != sample.want {
				t.Fatalf("project evidence ignored: %v %#v", err, doc)
			}
			for _, component := range doc.Components {
				if component.Name != "used" || component.Context != "" {
					t.Fatal("unused lock record leaked into the project graph", component)
				}
			}
		})
	}
}
