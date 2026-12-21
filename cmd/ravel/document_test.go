package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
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
			err := prepareDocument(t.Context(), &doc, tc.output, tc.report, opts)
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
		if tc.manager == "aws" {
			doc.Coverage.Inputs = []model.InputCoverage{{Source: tc.secondary}}
		}
		if overwritesSource(&doc, "alias", "") != tc.want || overwritesSource(&doc, "-", member) != tc.want {
			t.Errorf("unexpected conflict for %+v", tc)
		}
	}
}

func TestSavedAWSDeclarationsRemainLocal(t *testing.T) {
	t.Chdir(t.TempDir())
	const metadata = "declarations.json"
	const member = "inventory.zip!/package.json"
	if err := os.WriteFile(metadata, []byte(`{"schemaVersion":"1","organization":"Sample"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(metadata, "alias"); err != nil {
		t.Fatal(err)
	}
	doc := common.NewDocument("aws://123456789012", "test", "aws", nil)
	child := common.NewDocument(member, "package", "npm", nil)
	if err := common.AppendArtifact(&doc, child, "root", member, "archive=test"); err != nil {
		t.Fatal(err)
	}
	opts := documentOptions{Operation: "scan", MetadataFile: metadata}
	if err := opts.validate(); err != nil {
		t.Fatal(err)
	}
	if err := prepareDocument(t.Context(), &doc, "out.json", "", opts); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"scan", "enrich"} {
		if phase == "enrich" {
			if err := prepareDocument(t.Context(), &doc, "enriched.json", "", documentOptions{Operation: "enrich"}); err != nil {
				t.Fatal(err)
			}
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var saved model.Document
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
		if !overwritesSource(&saved, "alias", "") || !overwritesSource(&saved, "-", metadata) {
			t.Fatalf("%s: metadata unprotected", phase)
		}
		if overwritesSource(&saved, member, "") {
			t.Fatalf("%s: archive reference treated as a file", phase)
		}
		saved.Coverage.Inputs = append(saved.Coverage.Inputs, model.InputCoverage{Source: metadata})
		if !overwritesSource(&saved, "alias", "") {
			t.Fatalf("%s: cloud reference masked local declaration", phase)
		}
	}
}
