package graphmodel

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/deno"
	"github.com/Pirikara/Ravel/internal/collectors/pnpm"
	"github.com/Pirikara/Ravel/internal/collectors/yarn"
)

func TestNodeLocks(t *testing.T) {
	for _, tc := range []lockCase{
		{"pnpm", "pnpm-lock.yaml", Rooted, Contract{}, pnpmLock, pnpm.Collect},
		{"yarn-classic", "yarn.lock", Rooted, Contract{}, classicLock, yarn.Collect},
		{"yarn-berry", "yarn.lock", Rooted, Contract{}, berryLock, yarn.Collect},
		{"deno", "deno.lock", fromImports, Contract{rootKind: "depends_on", limitation: "unreachable_graph"}, denoLock, deno.Collect},
	} {
		tc.run(t)
	}
}

func nodeManifest(g Graph) object {
	return object{"name": "root", "version": "1.0.0", "private": true, "dependencies": requirements(g.Targets(0), "")}
}

func pnpmLock(g Graph) files {
	var b strings.Builder
	b.WriteString("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n")
	for _, dep := range g.Targets(0) {
		fmt.Fprintf(&b, "      %s:\n        specifier: 1.0.0\n        version: 1.0.0\n", dep)
	}
	b.WriteString("packages:\n")
	for v := 1; v < len(g); v++ {
		fmt.Fprintf(&b, "  %s@1.0.0:\n    resolution: {tarball: https://packages.example.invalid/%s.tgz}\n", Name(v), Name(v))
	}
	b.WriteString("snapshots:\n")
	for v := 1; v < len(g); v++ {
		fmt.Fprintf(&b, "  %s@1.0.0:", Name(v))
		if g[v] == 0 {
			b.WriteString(" {}\n")
			continue
		}
		b.WriteString("\n    dependencies:\n")
		for _, dep := range g.Targets(v) {
			fmt.Fprintf(&b, "      %s: 1.0.0\n", dep)
		}
	}
	return files{"package.json": nodeManifest(g), "pnpm-lock.yaml": b.String()}
}

func classicLock(g Graph) files {
	var b strings.Builder
	b.WriteString("# yarn lockfile v1\n")
	for v := 1; v < len(g); v++ {
		fmt.Fprintf(&b, "\n%s@1.0.0:\n  version %q\n  resolved %q\n", Name(v), "1.0.0", "https://packages.example.invalid/"+Name(v)+".tgz")
		if g[v] != 0 {
			b.WriteString("  dependencies:\n")
		}
		for _, dep := range g.Targets(v) {
			fmt.Fprintf(&b, "    %s %q\n", dep, "1.0.0")
		}
	}
	return files{"package.json": nodeManifest(g), "yarn.lock": b.String()}
}

func berryLock(g Graph) files {
	var b strings.Builder
	b.WriteString("__metadata:\n  version: 8\n")
	for v := range g {
		key, version, link := Name(v)+"@npm:1.0.0", "1.0.0", "hard"
		if v == 0 {
			key, version, link = "root@workspace:.", "0.0.0-use.local", "soft"
		}
		fmt.Fprintf(&b, "\n%q:\n  version: %s\n  resolution: %q\n", key, version, key)
		if g[v] != 0 {
			b.WriteString("  dependencies:\n")
		}
		for _, dep := range g.Targets(v) {
			fmt.Fprintf(&b, "    %s: %q\n", dep, "npm:1.0.0")
		}
		fmt.Fprintf(&b, "  linkType: %s\n", link)
	}
	return files{"package.json": nodeManifest(g), "yarn.lock": b.String()}
}

func denoLock(g Graph) files {
	specs, packages := object{}, object{}
	var imports strings.Builder
	for _, dep := range g.Targets(0) {
		spec := "npm:" + dep + "@1.0.0"
		specs[spec] = "1.0.0"
		fmt.Fprintf(&imports, "import %q;\n", spec)
	}
	for v := 1; v < len(g); v++ {
		deps := g.Targets(v)
		for i := range deps {
			deps[i] += "@1.0.0"
		}
		packages[Name(v)+"@1.0.0"] = object{"dependencies": deps}
	}
	return files{"main.ts": imports.String(), "deno.lock": object{"version": "5", "specifiers": specs, "npm": packages}}
}
