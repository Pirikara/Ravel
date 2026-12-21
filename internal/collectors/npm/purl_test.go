package npm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMissingResolvedPURLUsesOccurrenceSelectors(t *testing.T) {
	for _, tc := range []struct{ name, lock string }{
		{"legacy", `{"lockfileVersion":1,"dependencies":{
			"local":{"version":"1.0.0"},
			"lib":{"version":"1.0.0"},
			"parent":{"version":"2.0.0","requires":{"lib":"git+https://example.test/lib.git"},
				"dependencies":{"lib":{"version":"1.0.0"}}}
		}}`},
		{"no lock root", `{"lockfileVersion":2,"packages":{
			"node_modules/local":{"version":"1.0.0"},
			"node_modules/lib":{"version":"1.0.0"},
			"node_modules/parent":{"version":"2.0.0","dependencies":{"lib":"https://example.test/lib.tgz"}},
			"node_modules/parent/node_modules/lib":{"version":"1.0.0"}
		}}`},
		{"current", `{"lockfileVersion":3,"packages":{
			"":{"dependencies":{"local":"file:vendor/local.tgz","lib":"^1","parent":"2"}},
			"node_modules/local":{"version":"1.0.0"},
			"node_modules/lib":{"version":"1.0.0"},
			"node_modules/parent":{"version":"2.0.0","dependencies":{"lib":"git+https://example.test/lib.git"}},
			"node_modules/parent/node_modules/lib":{"version":"1.0.0"}
		}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for file, raw := range map[string]string{
				"package-lock.json": tc.lock,
				"package.json":      `{"dependencies":{"local":"file:vendor/local.tgz","lib":"^1","parent":"2"}}`,
			} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
			}
			doc, err := Collect(filepath.Join(dir, "package-lock.json"), "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 4 {
				t.Fatal(doc.Components)
			}
			byID := map[string]string{"root": "root"}
			for _, c := range doc.Components {
				byID[c.ID] = c.Name
			}
			sources := map[string]string{}
			for _, e := range doc.Edges {
				sources[e.To] = byID[e.From]
			}
			for _, c := range doc.Components {
				if c.Name == "local" || sources[c.ID] == "parent" {
					if c.PURL != "" || c.PURLBasis != "" || !c.RegistryAmbiguous {
						t.Errorf("non-registry package: %+v", c)
					}
				} else if c.PURL != "pkg:npm/"+c.Name+"@"+c.Version || c.PURLBasis != "ecosystem_inferred" {
					t.Errorf("registry package: %+v", c)
				}
			}
		})
	}
}
