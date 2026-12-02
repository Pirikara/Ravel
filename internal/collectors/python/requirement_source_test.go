package python

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestDirectRequirementSources(t *testing.T) {
	for _, tc := range []struct {
		name    string
		file    string
		collect func(string, string) (model.Document, error)
	}{
		{"requirements", "requirements.txt", CollectRequirements},
		{"pyproject", "pyproject.toml", CollectProject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join("..", "..", "..", "testdata", "fixtures", "requirements-origin-delimiters", tc.file)
			doc, err := tc.collect(file, "test")
			if err != nil || len(doc.Components) != 3 || len(doc.Origins) != 3 || doc.Coverage.GraphState != "partial" {
				t.Fatalf("source records: %#v %v", doc, err)
			}
			byID := map[string]model.Component{}
			for _, c := range doc.Components {
				if c.Version != "" || c.PURL != "" {
					t.Fatalf("source requirement was assigned a distribution version: %#v", c)
				}
				byID[c.ID] = c
			}
			for _, o := range doc.Origins {
				if o.Evidence.InputDigest == "" || o.Status != "declared" {
					t.Fatal("source evidence lost")
				}
				switch byID[o.Occurrence].Name {
				case "example-vcs":
					if o.SafeURL != "https://code.example.invalid/team/library.git" || o.Revision != "release/2" || o.Target != "subdirectory=packages/core" || o.VCSType != "git" {
						t.Fatalf("Git locator/ref/subdirectory confused: %#v", o)
					}
				case "example-encoded":
					if o.SafeURL != "ssh://code.example.invalid/team/library%40tools.git" || o.Revision != "" {
						t.Fatalf("encoded path separator became a revision: %#v", o)
					}
				case "example-archive":
					if o.SafeURL != "https://packages.example.invalid/archive;flavor/src.tar.gz" || o.Kind != "download_url" {
						t.Fatalf("archive path became a marker: %#v", o)
					}
					found := false
					for _, e := range doc.Edges {
						found = found || e.To == o.Occurrence && e.Condition == "python_version >= '3.11'"
					}
					if !found {
						t.Fatal("actual environment marker missing")
					}
				}
			}
			for _, source := range doc.Development {
				if strings.Contains(source.SafeURL, "@release") || strings.Contains(source.SafeURL, "#subdirectory") {
					t.Fatalf("repository locator contains a requirement selector: %#v", source)
				}
			}
		})
	}
}

func TestDirectRequirementOriginBoundaries(t *testing.T) {
	for _, raw := range []string{
		"git+https://code.example.invalid/library.git@",
		"git+https://code.example.invalid/library.git#subdirectory=../outside",
		"git+https://code.example.invalid/library.git#subdirectory=a&subdirectory=b",
		"unknown+https://code.example.invalid/library.git",
	} {
		if o, ok := directRequirementOrigin(raw); ok {
			t.Fatalf("unrepresented locator accepted: %#v", o)
		}
	}
	o, ok := directRequirementOrigin("git+https://user:hidden@code.example.invalid/library.git@v1?token=hidden#subdirectory=src")
	if !ok || o.SafeURL != "https://code.example.invalid/library.git" || o.Revision != "v1" || o.Target != "subdirectory=src" {
		t.Fatalf("clean source identity: %#v %v", o, ok)
	}
}
