package githubactions

import (
	"os"
	"path/filepath"
	"testing"

	packageurl "github.com/package-url/packageurl-go"
)

func TestWorkflowSlashRefs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "workflow.yml")
	data := "jobs:\n  publish:\n    steps:\n      - uses: example/project@release/v1\n      - uses: example/project@refs/tags/v2.0.0\n      - uses: example/project/path/action@feature/v1\n"
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := Collect(file, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 3 || len(doc.Edges) != 3 || len(doc.Origins) != 3 {
		t.Fatalf("slash refs lost identities: %#v", doc)
	}
	for _, c := range doc.Components {
		p, err := packageurl.FromString(c.PURL)
		if err != nil || p.Version != c.Version {
			t.Fatalf("ref changed in PURL: %s %s %v", c.Version, c.PURL, err)
		}
		if c.Version == "feature/v1" && p.Subpath != "path/action" {
			t.Fatalf("ref and action subpath conflated: %#v", p)
		}
	}
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "unresolved_dependency" {
			t.Fatal("supported ref remained unresolved")
		}
	}
}
