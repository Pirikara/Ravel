package graphmodel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/gomod"
	"github.com/Pirikara/Ravel/internal/collectors/maven"
)

func TestMavenTree(t *testing.T) {
	tc := lockCase{"maven", "dependency-tree.json", tree, Contract{Prefix: "example:", limitation: "manifest_freshness_unverified"}, mavenTree, maven.CollectTree}
	tc.run(t)
}

func mavenTree(g Graph) files {
	var node func(int) object
	node = func(v int) object {
		children := []object{}
		for w := 1; w < len(g); w++ {
			if g[v]&(1<<w) != 0 {
				children = append(children, node(w))
			}
		}
		return object{"groupId": "example", "artifactId": Name(v), "version": "1.0.0", "type": "jar", "scope": "compile", "children": children}
	}
	return files{"dependency-tree.json": node(0)}
}

func TestGoSelection(t *testing.T) {
	// Each assignment invokes the real Go tool, so keep this model at three
	// modules. Use pre-pruning module semantics and local replacements only.
	const n = 3
	dir := t.TempDir()
	for v := 1; v <= n; v++ {
		if err := os.Mkdir(filepath.Join(dir, Name(v)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	spec := Contract{Prefix: "example.org/", Version: "v1.0.0", project: "example.org/root", limitation: "transitive_graph_unavailable"}
	table := reachability(t, n)
	for mask := range table.values {
		g, reachable := table.topology(n, mask)
		for v := range g {
			var mod strings.Builder
			fmt.Fprintf(&mod, "module example.org/%s\n\ngo 1.16\n", Name(v))
			for _, dep := range g.Targets(v) {
				fmt.Fprintf(&mod, "require example.org/%s v1.0.0\n", dep)
			}
			folder := dir
			if v == 0 {
				for w := 1; w <= n; w++ {
					fmt.Fprintf(&mod, "replace example.org/%s => ./%s\n", Name(w), Name(w))
				}
			} else {
				folder = filepath.Join(dir, Name(v))
			}
			if err := os.WriteFile(filepath.Join(folder, "go.mod"), []byte(mod.String()), 0600); err != nil {
				t.Fatal(err)
			}
		}
		doc, err := gomod.CollectResolved(filepath.Join(dir, "go.mod"), "root", false)
		if err != nil {
			t.Fatalf("mask=%#x: %v", mask, err)
		}
		// go list -m all determines the selected set. Only the root's direct
		// declarations are evidence for edges in this resolver mode.
		direct := make(Graph, n+1)
		direct[0] = g[0]
		direct.check(t, mask, reachable, reachable, spec, doc)
	}
	t.Logf("packages=%d graphs=%d", n, len(table.values))
	recordResult(t, map[string]int{"packages": n, "graphs": len(table.values)})
}
