package graphmodel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/bun"
	"github.com/Pirikara/Ravel/internal/collectors/npm"
	"github.com/Pirikara/Ravel/internal/model"
)

func (g Graph) lock(manager string) map[string]any {
	packages := map[string]any{}
	lock := map[string]any{"packages": packages}
	for u, targets := range g {
		deps := map[string]string{}
		for v := range g {
			if targets&(1<<v) != 0 {
				deps[names[v]] = "1.0.0"
			}
		}
		name := names[u]
		if manager == "npm" {
			lock["lockfileVersion"] = 3
			key := ""
			if u != 0 {
				key = "node_modules/" + name
			}
			packages[key] = map[string]any{"name": name, "version": "1.0.0", "dependencies": deps}
		} else if u == 0 {
			lock["lockfileVersion"] = 1
			lock["workspaces"] = map[string]any{"": map[string]any{"name": name, "dependencies": deps}}
		} else {
			packages[name] = []any{name + "@1.0.0", "", map[string]any{"dependencies": deps}, ""}
		}
	}
	return lock
}

type files map[string]any // strings are literal files, other values are encoded as JSON
type object = map[string]any

type lockCase struct {
	name, filename string
	shape          Shape
	spec           Contract
	render         func(Graph) files
	collect        func(string, string) (model.Document, error)
}

func (tc lockCase) run(t *testing.T) {
	t.Run(tc.name, func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		Run(t, tc.shape, tc.spec, func(g Graph) (model.Document, error) {
			for path, content := range tc.render(g) {
				var raw []byte
				switch v := content.(type) {
				case string:
					raw = []byte(v)
				default:
					b, err := json.Marshal(content)
					if err != nil {
						t.Fatal(err)
					}
					raw = b
				}
				if err := os.WriteFile(filepath.Join(dir, path), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			return tc.collect(filepath.Join(dir, tc.filename), "root")
		})
	})
}

func TestDependencyClosure(t *testing.T) {
	for _, tc := range []lockCase{
		{"npm", "package-lock.json", allLocks, Contract{orphans: true}, func(g Graph) files {
			return files{"package-lock.json": g.lock("npm")}
		}, npm.Collect},
		{"bun", "bun.lock", allLocks, Contract{orphans: true}, func(g Graph) files {
			return files{"bun.lock": g.lock("bun")}
		}, bun.Collect},
	} {
		tc.run(t)
	}
}

func requirements(targets []string, prefix string) map[string]string {
	result := map[string]string{}
	for _, dep := range targets {
		result[prefix+dep] = "1.0.0"
	}
	return result
}
