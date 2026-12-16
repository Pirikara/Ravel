// Package graphmodel checks the collectors against a bounded graph specification.
package graphmodel

import (
	"encoding/json"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

var names = [...]string{"root", "alpha", "bravo", "charlie", "delta"}

// Row 0 is the root. Each row is the bit set of its direct successors.
type Graph []int

// Name gives a stable, distinct package name for each vertex.
func Name(v int) string { return names[v] }

// Targets lists all successors in vertex order.
func (g Graph) Targets(u int) []string {
	out := []string{}
	for v := 1; v < len(g); v++ {
		if g[u]&(1<<v) != 0 {
			out = append(out, Name(v))
		}
	}
	return out
}

// Shape restricts enumeration to the graph language of an input format.
type Shape int

const (
	allLocks    Shape = iota // includes stale, disconnected records
	Rooted                   // every package is reachable
	dag                      // rooted and acyclic
	tree                     // rooted with one incoming edge per package
	installed                // all packages are installed, not necessarily required
	fromImports              // at least one explicit import, stale records are possible
)

func (g Graph) accepts(shape Shape, reachable int) bool {
	all := 1<<len(g) - 1
	switch shape {
	case allLocks:
		return true
	case installed:
		return g[0] == all&^1
	case fromImports:
		return g[0] != 0
	}
	if reachable != all&^1 {
		return false
	}
	switch shape {
	case Rooted:
		return true
	case tree:
		count := 0
		for _, row := range g {
			count += bits.OnesCount(uint(row))
		}
		return count == len(g)-1
	case dag:
		// Every nonempty induced subgraph of a DAG has a sink.
		for subset := 2; subset <= all; subset += 2 {
			sink := false
			for u, row := range g {
				if subset&(1<<u) != 0 && row&subset == 0 {
					sink = true
					break
				}
			}
			if !sink {
				return false
			}
		}
		return true
	default:
		panic("unknown graph shape")
	}
}

// Contract describes how a single-format document represents the model.
type Contract struct {
	Prefix, Version            string
	project, projectVersion    string // explicit project component between document root and dependencies
	orphans                    bool   // collector reports individual unreachable packages
	rootKind                   string
	limitation, limitationName string // one explicit collector limitation, when applicable
	transitiveCondition        string // when the lock includes unselected feature/target edges
}

// Run checks every assignment in the selected shape. The callback supplies
// the real collector output for the generated input, without filtering it.
func Run(t *testing.T, shape Shape, contract Contract, collect func(Graph) (model.Document, error)) {
	t.Helper()
	n := 3
	if os.Getenv("RAVEL_GRAPH_EXHAUSTIVE") == "1" {
		n = 4
	}
	count := 0
	table := reachability(t, n)
	for mask := range table.values {
		g, reachable := table.topology(n, mask)
		if !g.accepts(shape, reachable) {
			continue
		}
		doc, err := collect(g)
		if err != nil {
			t.Fatalf("mask=%#x: %v", mask, err)
		}
		inventory := (1<<len(g) - 1) &^ 1
		if shape == fromImports {
			inventory = reachable
		}
		g.check(t, mask, inventory, reachable, contract, doc)
		count++
	}
	// Guard the size of each bounded space independently of the filters.
	want := map[Shape][2]int{
		allLocks: {512, 65536}, Rooted: {304, 46592}, fromImports: {448, 61440},
		dag: {79, 3377}, tree: {16, 125}, installed: {64, 4096},
	}[shape][n-3]
	if count != want {
		t.Fatalf("enumerated %d graphs, want %d", count, want)
	}
	t.Logf("packages=%d graphs=%d", n, count)
	recordResult(t, map[string]int{"packages": n, "graphs": count})
}

func (g Graph) check(t *testing.T, mask, inventory, reachable int, spec Contract, doc model.Document) {
	t.Helper()
	if spec.Version == "" {
		spec.Version = "1.0.0"
	}
	if spec.rootKind == "" {
		spec.rootKind = "direct"
	}
	byName := map[string]int{}
	for v := 1; v < len(g); v++ {
		byName[spec.Prefix+Name(v)] = v
	}
	ids := map[string]int{"root": 0}
	seen := 0
	project := ""
	for _, c := range doc.Components {
		_, duplicate := ids[c.ID]
		if duplicate || c.ID == "" {
			t.Fatalf("mask=%#x: invalid ID %q", mask, c.ID)
		}
		if spec.project != "" && c.Kind == "application" && c.Name == spec.project && project == "" && c.Version == spec.projectVersion {
			project = c.ID
			ids[project] = 0
			continue
		}
		v, known := byName[c.Name]
		if !known || seen&(1<<v) != 0 || c.Version != spec.Version || c.Kind != "package" {
			t.Fatalf("mask=%#x: unexpected or duplicate component %s %s %s", mask, c.Name, c.Version, c.Kind)
		}
		ids[c.ID] = v
		seen |= 1 << v
	}
	if seen != inventory || (spec.project != "") != (project != "") {
		t.Fatalf("mask=%#x: package bits got %b want %b, project %q", mask, seen, inventory, project)
	}
	got := make(Graph, len(g))
	hasProjectEdge := false
	for _, e := range doc.Edges {
		if spec.project != "" && e.From == "root" && e.To == project && e.Kind == "project" && e.Condition == "" && !hasProjectEdge {
			hasProjectEdge = true
			continue
		}
		u, fromOK := ids[e.From]
		v, toOK := ids[e.To]
		kind := "depends_on"
		if u == 0 {
			kind = spec.rootKind
		}
		if !fromOK || !toOK || v == 0 || spec.project != "" && e.From == "root" || got[u]&(1<<v) != 0 {
			t.Fatalf("mask=%#x: unexpected or duplicate edge %+v", mask, e)
		}
		if e.Kind != kind {
			t.Fatalf("mask=%#x: edge kind %s -> %s got %s, want %s", mask, Name(u), Name(v), e.Kind, kind)
		}
		condition := ""
		if u != 0 {
			condition = spec.transitiveCondition
		}
		if e.Condition != condition {
			t.Fatalf("mask=%#x: expected condition %q on edge %+v", mask, condition, e)
		}
		got[u] |= 1 << v
	}
	if (spec.project != "") != hasProjectEdge {
		t.Fatalf("mask=%#x: missing project edge", mask)
	}
	for u := range g {
		if (u == 0 || inventory&(1<<u) != 0) && got[u] != g[u] {
			t.Fatalf("mask=%#x: edges from %s got %b, want %b", mask, Name(u), got[u], g[u])
		}
	}
	orphans, conditional := 0, 0
	if spec.transitiveCondition != "" {
		for _, row := range g[1:] {
			conditional |= row
		}
	}
	reported := 0
	limited := false
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "missing_source" || (spec.limitation == "unreachable_graph" && issue.Code == "source_unresolved") {
			continue
		}
		if spec.limitation != "" && !limited && issue.Code == spec.limitation && issue.Name == spec.limitationName {
			limited = true
			continue
		}
		v, known := byName[issue.Name]
		if issue.Code == "conditional_graph" && known && spec.transitiveCondition != "" {
			reported |= 1 << v
			continue
		}
		if !spec.orphans || issue.Code != "unreachable_graph" || !known || orphans&(1<<v) != 0 {
			t.Fatalf("mask=%#x: unexpected or duplicate issue %+v", mask, issue)
		}
		orphans |= 1 << v
	}
	if spec.limitation != "" && !limited {
		t.Fatalf("mask=%#x: missing graph limitation %s", mask, spec.limitation)
	}
	if reported != conditional {
		t.Fatalf("mask=%#x: conditional targets got %b want %b", mask, reported, conditional)
	}
	if spec.orphans && orphans != seen&^reachable {
		want := seen &^ reachable
		t.Fatalf("mask=%#x: unreachable packages got %b, want %b, adjacency %b", mask, orphans, want, g)
	}
	checkProjection(t, mask, doc, false)
}

// CI collects a separate record per completed test. Packages may run in
// parallel, so never append to a shared report from a test process.
func recordResult(t *testing.T, counts map[string]int) {
	t.Helper()
	dir := os.Getenv("RAVEL_GRAPH_RESULTS_DIR")
	if dir == "" {
		return
	}
	name := strings.ReplaceAll(t.Name(), "/", "-")
	data, err := json.Marshal(counts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}
