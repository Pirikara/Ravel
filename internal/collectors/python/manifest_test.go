package python

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectDeclarations(t *testing.T) {
	file := filepath.Join("..", "..", "..", "testdata", "fixtures", "pyproject-declarations", "pyproject.toml")
	doc, err := CollectProject(file, "test")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Root == nil || doc.Root.Name != "example-project" || doc.Root.Version != "" || len(doc.Components) != 9 || doc.Coverage.GraphState != "partial" {
		t.Fatalf("declaration inventory: %#v", doc)
	}
	if len(doc.Development) < 1 {
		t.Fatal("project source missing")
	}
	for _, c := range doc.Components {
		if c.Name == "example-build-backend" || len(c.Evidence) != 1 || c.Evidence[0].InputDigest == "" || c.Evidence[0].Collector != "python-pyproject" {
			t.Fatalf("build metadata or evidence confused: %#v", c)
		}
		if c.Name == "Example_Core" && (c.Version != "1.2.3" || c.PURL != "pkg:pypi/example-core@1.2.3" || c.PURLBasis != "ecosystem_inferred") {
			t.Fatalf("exact declaration lost: %#v", c)
		}
		if c.Name == "example-range" {
			if c.Version != "" || c.PURL != "" || !strings.Contains(c.Context, "requestedExtras=fast") {
				t.Fatalf("range became an exact version: %#v", c)
			}
			found := false
			for _, e := range doc.Edges {
				found = found || e.To == c.ID && strings.Contains(e.Condition, "constraint=(>=2,<3)") && strings.Contains(e.Condition, "python_version >= '3.11'")
			}
			if !found {
				t.Fatal("range or marker lost")
			}
		}
	}
	git := false
	for _, o := range doc.Origins {
		git = git || o.Kind == "vcs" && o.SafeURL == "https://code.example.invalid/team/library.git" && o.Revision == "v2.0"
	}
	if !git {
		t.Fatal("Git locator and revision not separated")
	}
}

func TestProjectGroups(t *testing.T) {
	file := filepath.Join("..", "..", "..", "testdata", "fixtures", "pyproject-groups", "pyproject.toml")
	doc, err := CollectProject(file, "test")
	if err != nil || len(doc.Components) != 4 || len(doc.Edges) != 4 {
		t.Fatalf("normalized includes or repeated declaration confused: %#v %v", doc, err)
	}
}

func TestProjectUnresolvedDeclarations(t *testing.T) {
	for _, tc := range []struct{ name, manifest, issue string }{
		{"dynamic", "[project]\nname='demo'\ndynamic=['dependencies']\ndependencies=['not-authoritative==1']\n", "python_manifest_dynamic_dependencies"},
		{"cycle", "[dependency-groups]\na=[{include-group='b'}]\nb=[{include-group='a'}]\n", "python_manifest_group_unresolved"},
		{"missing", "[dependency-groups]\na=[{include-group='missing'}]\n", "python_manifest_group_unresolved"},
		{"collision", "[dependency-groups]\nQA_Tools=['example==1']\nqa-tools=['other==2']\n", "python_manifest_group_ambiguous"},
		{"option", "[project]\nname='demo'\ndependencies=['-r hidden.txt']\n", "unsupported_requirement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pyproject.toml")
			if err := os.WriteFile(file, []byte(tc.manifest), 0600); err != nil {
				t.Fatal(err)
			}
			doc, err := CollectProject(file, "test")
			if err != nil || len(doc.Components) != 0 || doc.Coverage.GraphState != "partial" {
				t.Fatalf("unresolved declarations asserted: %#v %v", doc, err)
			}
			found := false
			for _, issue := range doc.Coverage.Issues {
				found = found || issue.Code == tc.issue
			}
			if !found {
				t.Fatalf("coverage issue missing: %#v", doc.Coverage)
			}
		})
	}
}

func TestProjectDirectRequirements(t *testing.T) {
	for _, tc := range []struct{ text, source, marker string }{
		{"example @ https://packages.example.invalid/archive;part.whl", "https://packages.example.invalid/archive;part.whl", ""},
		{"example[fast] @ https://packages.example.invalid/archive.whl ; python_version > '3.10'", "https://packages.example.invalid/archive.whl", "python_version > '3.10'"},
	} {
		r, source, ok := parseProjectRequirement(tc.text)
		if !ok || source != tc.source || r.marker != tc.marker || r.exactVersion != "" {
			t.Fatalf("direct requirement: %#v %q %v", r, source, ok)
		}
	}
}
