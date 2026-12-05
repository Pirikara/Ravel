package python

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPoetryPinnedForksRetainRootScopeAndPackageTargets(t *testing.T) {
	for _, scope := range []string{"base", "extra", "group"} {
		t.Run(scope, func(t *testing.T) {
			dir := t.TempDir()
			lock := ""
			for i, marker := range []string{"python_version < '3.12'", "python_version >= '3.12'"} {
				version := fmt.Sprintf("%d.0.0", i+1)
				lock += fmt.Sprintf("[[package]]\nname='alpha'\nversion='%s'\nmarkers=%q\n[package.dependencies]\nleaf={version='==%s',markers=%q}\n[[package]]\nname='leaf'\nversion='%s'\nmarkers=%q\n", version, marker, version, marker, version, marker)
			}
			lock += "[metadata]\nlock-version='2.1'\n"
			deps := `["alpha==1.0.0; python_version < '3.12'", "alpha==2.0.0; python_version >= '3.12'"]`
			manifest := "[project]\ndependencies=" + deps + "\n"
			if scope == "extra" {
				manifest = "[project.optional-dependencies]\nfeature=" + deps + "\n"
			} else if scope == "group" {
				manifest = `[tool.poetry.group.dev.dependencies]
alpha=[{version='==1.0.0',markers="python_version < '3.12'"},{version='==2.0.0',markers="python_version >= '3.12'"}]
`
			}
			for name, content := range map[string]string{"poetry.lock": lock, "pyproject.toml": manifest} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			doc, err := CollectPoetry(filepath.Join(dir, "poetry.lock"), "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Edges) != 4 {
				t.Fatalf("expected two root and two package edges: %#v", doc.Edges)
			}
			versions, names := map[string]string{}, map[string]string{}
			for _, c := range doc.Components {
				versions[c.ID], names[c.ID] = c.Version, c.Name
			}
			for _, edge := range doc.Edges {
				if edge.From != "root" && versions[edge.From] != versions[edge.To] {
					t.Fatal("crossed fork targets", edge)
				}
				marker := "python_version < '3.12'"
				if versions[edge.To] == "2.0.0" {
					marker = "python_version >= '3.12'"
				}
				if !strings.Contains(edge.Condition, marker) {
					t.Fatal("lost marker evidence", edge)
				}
				if edge.From == "root" {
					if names[edge.To] != "alpha" {
						t.Fatal("root attached to a transitive package")
					}
					if scope == "extra" && !strings.Contains(edge.Condition, "extra=feature") || scope == "group" && !strings.Contains(edge.Condition, "group=dev") {
						t.Fatal("lost declaration scope", edge)
					}
				}
			}
		})
	}
}

func TestPoetryPinSelectionIsConservative(t *testing.T) {
	for _, tc := range []struct {
		requirement string
		count       int
	}{
		{"alpha==1.0", 1}, {"alpha==9.0.0", 0}, {"alpha>=1", 0}, {"alpha===1.0", 0},
	} {
		t.Run(tc.requirement, func(t *testing.T) {
			dir := t.TempDir()
			lock := "[[package]]\nname='alpha'\nversion='1.0.0'\n[[package]]\nname='alpha'\nversion='2.0.0'\n[metadata]\nlock-version='2.1'\n"
			if err := os.WriteFile(filepath.Join(dir, "poetry.lock"), []byte(lock), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[project]\ndependencies=["+fmt.Sprintf("%q", tc.requirement)+"]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := CollectPoetry(filepath.Join(dir, "poetry.lock"), "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Edges) != tc.count {
				t.Fatalf("requirement %s selected arbitrary candidates: %#v", tc.requirement, doc.Edges)
			}
		})
	}
}

func TestPoetryComplexPinRemainsUnverifiedInsteadOfDiscardingASoleCandidate(t *testing.T) {
	dir := t.TempDir()
	lock := "[[package]]\nname='alpha'\nversion='1.0.0rc1'\n[metadata]\nlock-version='2.1'\n"
	manifest := "[project]\ndependencies=['alpha==1.0rc1']\n"
	for name, content := range map[string]string{"poetry.lock": lock, "pyproject.toml": manifest} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := CollectPoetry(filepath.Join(dir, "poetry.lock"), "test")
	if err != nil || len(doc.Edges) != 1 {
		t.Fatalf("discarded an unverified sole candidate: err=%v edges=%#v", err, doc.Edges)
	}
	found := false
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "dependency_constraint_unverified" {
			found = true
		}
	}
	if !found {
		t.Fatal("unverified PEP 440 spelling was claimed as a verified match")
	}
}
