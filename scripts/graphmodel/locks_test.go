package graphmodel

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/bundler"
	"github.com/Pirikara/Ravel/internal/collectors/cargo"
	"github.com/Pirikara/Ravel/internal/collectors/composer"
	"github.com/Pirikara/Ravel/internal/collectors/nuget"
	"github.com/Pirikara/Ravel/internal/collectors/python"
)

func TestPackageLocks(t *testing.T) {
	for _, tc := range []lockCase{
		{"uv", "uv.lock", Rooted, Contract{project: "root", projectVersion: "1.0.0"}, uvLock, python.CollectUV},
		{"poetry", "poetry.lock", Rooted, Contract{limitation: "manifest_freshness_unverified"}, poetryLock, python.CollectPoetry},
		{"cargo", "Cargo.lock", dag, Contract{limitation: "conditional_graph", limitationName: "feature and target selection", transitiveCondition: "feature_or_target_unselected"}, cargoLock, cargo.Collect},
		{"nuget", "packages.lock.json", dag, Contract{}, nugetLock, nuget.Collect},
		{"composer", "composer.lock", Rooted, Contract{Prefix: "example/", limitation: "manifest_freshness_unverified"}, composerLock, composer.Collect},
		{"bundler", "Gemfile.lock", dag, Contract{}, bundlerLock, bundler.Collect},
	} {
		tc.run(t)
	}
}

func pyproject(g Graph) string {
	var b strings.Builder
	b.WriteString("[project]\nname=\"root\"\nversion=\"1.0.0\"\nrequires-python=\">=3.10\"\ndependencies=[")
	for _, dep := range g.Targets(0) {
		fmt.Fprintf(&b, "%q,", dep+"==1.0.0")
	}
	b.WriteString("]\n")
	return b.String()
}

func uvLock(g Graph) files {
	var b strings.Builder
	b.WriteString("version = 1\nrevision = 1\nrequires-python = \">=3.10\"\n")
	for v := range g {
		fmt.Fprintf(&b, "\n[[package]]\nname = %q\nversion = \"1.0.0\"\n", Name(v))
		if v == 0 {
			b.WriteString("source = { virtual = \".\" }\n")
		} else {
			b.WriteString("source = { registry = \"https://packages.example.invalid/simple\" }\n")
		}
		b.WriteString("dependencies = [\n")
		for _, dep := range g.Targets(v) {
			fmt.Fprintf(&b, "  { name = %q },\n", dep)
		}
		b.WriteString("]\n")
	}
	return files{"pyproject.toml": pyproject(g), "uv.lock": b.String()}
}

func poetryLock(g Graph) files {
	var b strings.Builder
	for v := 1; v < len(g); v++ {
		fmt.Fprintf(&b, "[[package]]\nname = %q\nversion = \"1.0.0\"\n", Name(v))
		b.WriteString("description = \"\"\noptional = false\npython-versions = \">=3.10\"\ngroups = [\"main\"]\nfiles = []\n")
		if g[v] != 0 {
			b.WriteString("\n[package.dependencies]\n")
		}
		for _, dep := range g.Targets(v) {
			fmt.Fprintf(&b, "%s = \"==1.0.0\"\n", dep)
		}
		b.WriteString("\n")
	}
	b.WriteString("[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.10\"\n")
	return files{"pyproject.toml": pyproject(g), "poetry.lock": b.String()}
}

func cargoLock(g Graph) files {
	var manifest, lock strings.Builder
	manifest.WriteString("[package]\nname = \"root\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[dependencies]\n")
	for _, dep := range g.Targets(0) {
		fmt.Fprintf(&manifest, "%s = \"=1.0.0\"\n", dep)
	}
	lock.WriteString("version = 4\n")
	for v := range g {
		fmt.Fprintf(&lock, "\n[[package]]\nname = %q\nversion = \"1.0.0\"\n", Name(v))
		if v != 0 {
			lock.WriteString("source = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
		}
		lock.WriteString("dependencies = [\n")
		for _, dep := range g.Targets(v) {
			fmt.Fprintf(&lock, " %q,\n", dep)
		}
		lock.WriteString("]\n")
	}
	return files{"Cargo.toml": manifest.String(), "Cargo.lock": lock.String()}
}

func nugetLock(g Graph) files {
	packages := object{}
	for v := 1; v < len(g); v++ {
		pkg := object{"type": "Transitive", "resolved": "1.0.0", "dependencies": requirements(g.Targets(v), "")}
		if g[0]&(1<<v) != 0 {
			pkg["type"] = "Direct"
			pkg["requested"] = "[1.0.0, )"
		}
		packages[Name(v)] = pkg
	}
	return files{"packages.lock.json": object{"version": 2, "dependencies": object{"net8.0": packages}}}
}

func composerLock(g Graph) files {
	var packages []object
	for v := 1; v < len(g); v++ {
		packages = append(packages, object{"name": "example/" + Name(v), "type": "library", "version": "1.0.0", "require": requirements(g.Targets(v), "example/")})
	}
	return files{"composer.json": object{"name": "example/root", "require": requirements(g.Targets(0), "example/")},
		"composer.lock": object{"packages": packages, "packages-dev": []object{}}}
}

func bundlerLock(g Graph) files {
	var b strings.Builder
	b.WriteString("GEM\n  remote: https://gems.example.invalid/\n  specs:\n")
	for v := 1; v < len(g); v++ {
		fmt.Fprintf(&b, "    %s (1.0.0)\n", Name(v))
		for _, dep := range g.Targets(v) {
			fmt.Fprintf(&b, "      %s (= 1.0.0)\n", dep)
		}
	}
	b.WriteString("\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n")
	for _, dep := range g.Targets(0) {
		fmt.Fprintf(&b, "  %s (= 1.0.0)\n", dep)
	}
	b.WriteString("\nBUNDLED WITH\n   2.6.0\n")
	return files{"Gemfile.lock": b.String()}
}
