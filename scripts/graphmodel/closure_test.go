// Package graphmodel checks the collectors against a bounded graph specification.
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

var names = [...]string{"root", "alpha", "bravo", "charlie", "delta"}

// Row 0 is the root. Each row is the bit set of its direct successors.
type graph []int

func topology(n, mask int) graph {
	g := make(graph, n+1)
	for u := range g {
		for v := 1; v <= n; v++ {
			if u == v {
				continue
			}
			g[u] |= (mask & 1) << v
			mask >>= 1
		}
	}
	return g
}

// Intersect all root-containing closed subsets (Closure.lean). This uses
// neither the collector's work queue nor its output edges.
func (g graph) reachable() int {
	all := 1<<len(g) - 1
	result := all
subsets:
	for s := 1; s <= all; s += 2 {
		for u, targets := range g {
			if s&(1<<u) != 0 && targets&^s != 0 {
				continue subsets
			}
		}
		result &= s
	}
	return result
}

func (g graph) lock(manager string) map[string]any {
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

func (g graph) check(t *testing.T, mask int, doc model.Document) {
	t.Helper()
	if len(doc.Components) != len(g)-1 {
		t.Fatalf("mask=%#x: got %d packages, want %d", mask, len(doc.Components), len(g)-1)
	}
	byName := map[string]int{}
	for v := 1; v < len(g); v++ {
		byName[names[v]] = v
	}
	ids := map[string]int{"root": 0}
	seen := 0
	for _, c := range doc.Components {
		v, known := byName[c.Name]
		_, duplicate := ids[c.ID]
		if !known || duplicate || c.ID == "" || seen&(1<<v) != 0 || c.Version != "1.0.0" {
			t.Fatalf("mask=%#x: unexpected or duplicate component %+v", mask, c)
		}
		ids[c.ID] = v
		seen |= 1 << v
	}
	got := make(graph, len(g))
	for _, e := range doc.Edges {
		u, fromOK := ids[e.From]
		v, toOK := ids[e.To]
		kind := "depends_on"
		if u == 0 {
			kind = "direct"
		}
		if !fromOK || !toOK || e.Kind != kind || got[u]&(1<<v) != 0 {
			t.Fatalf("mask=%#x: unexpected or duplicate edge %+v", mask, e)
		}
		got[u] |= 1 << v
	}
	for u := range g {
		if got[u] != g[u] {
			t.Fatalf("mask=%#x: edges from %s got %b, want %b", mask, names[u], got[u], g[u])
		}
	}
	orphans := 0
	for _, issue := range doc.Coverage.Issues {
		// These minimal locks deliberately omit registry URLs.
		if issue.Code == "missing_source" {
			continue
		}
		v, known := byName[issue.Name]
		if issue.Code != "unreachable_graph" || !known || orphans&(1<<v) != 0 {
			t.Fatalf("mask=%#x: unexpected or duplicate issue %+v", mask, issue)
		}
		orphans |= 1 << v
	}
	if want := seen &^ g.reachable(); orphans != want {
		t.Fatalf("mask=%#x: unreachable packages got %b, want %b, adjacency %b", mask, orphans, want, g)
	}
}

func TestDependencyClosure(t *testing.T) {
	n := 3
	if os.Getenv("RAVEL_GRAPH_EXHAUSTIVE") == "1" {
		n = 4
	}
	for _, tc := range []struct {
		manager, filename string
		collect           func(string, string) (model.Document, error)
	}{
		{"npm", "package-lock.json", npm.Collect},
		{"bun", "bun.lock", bun.Collect},
	} {
		t.Run(tc.manager, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.filename)
			// n root edges and n*(n-1) directed package edges.
			for mask := 0; mask < 1<<(n*n); mask++ {
				g := topology(n, mask)
				raw, err := json.Marshal(g.lock(tc.manager))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				doc, err := tc.collect(path, "root")
				if err != nil {
					t.Fatalf("mask=%#x: %v", mask, err)
				}
				g.check(t, mask, doc)
			}
		})
	}
}
