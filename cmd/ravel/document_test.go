package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
)

// A reference in the SBOM can have the same spelling as an unrelated
// local file. Only the local metadata file is an input to an AWS scan.
func TestPrepareDocumentLogicalSources(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	member := "deployment.zip!/python/pkg.dist-info/METADATA"
	if err := os.MkdirAll(filepath.Dir(member), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(member, []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Link(member, alias); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, output, report, metadata string
		reject                         bool
	}{
		{"logical output", member, "", "", false},
		{"logical report", "-", alias, "", false},
		{"metadata output", alias, "", member, true},
		{"metadata report", "-", member, alias, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := common.NewDocument("aws://123456789012", "test", "aws", nil)
			doc.Sources = []string{member}
			opts := documentOptions{Operation: "scan", MetadataFile: tc.metadata}
			err := prepareDocument(&doc, tc.output, tc.report, opts)
			if (err != nil) != tc.reject {
				t.Fatalf("reject=%v, err=%v", tc.reject, err)
			}
			if len(doc.Sources) != 1 || doc.Sources[0] != member {
				t.Fatalf("changed sources: %v", doc.Sources)
			}
		})
	}
}

func TestDocumentSourceOverwriteProtection(t *testing.T) {
	t.Chdir(t.TempDir())
	// A local filename can also look like a member of an archive.
	const member = "source.zip!/manifest.json"
	if err := os.Mkdir("source.zip!", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(member, []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(member, "alias"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		manager, primary, secondary string
		want                        bool
	}{
		{"aws", "aws://123456789012", member, false},
		{"npm", member, "", true},
		{"multi", "merged", member, true},
		{"npm", "other", "", false},
	} {
		doc := common.NewDocument(tc.primary, "test", tc.manager, nil)
		doc.Sources = []string{tc.secondary}
		if overwritesSource(&doc, "alias", "") != tc.want || overwritesSource(&doc, "-", member) != tc.want {
			t.Errorf("unexpected conflict for %+v", tc)
		}
	}
}
