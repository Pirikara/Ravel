package bundler

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBundlerEmptyLockedInventoryIsDistinctFromMissingSpecs(t *testing.T) {
	for _, sample := range []struct {
		data  string
		valid bool
	}{
		{"GEM\n  remote: https://gems.example.invalid/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n\nBUNDLED WITH\n   4.0.20\n", true},
		{"", false}, {"DEPENDENCIES\n", false}, {"GEM\n  specs:\nDEPENDENCIES\n  absent\n", false},
	} {
		path := filepath.Join(t.TempDir(), "Gemfile.lock")
		if err := os.WriteFile(path, []byte(sample.data), 0o600); err != nil {
			t.Fatal(err)
		}
		doc, err := Collect(path, "test")
		if (err == nil) != sample.valid {
			t.Fatalf("valid=%v: %v", sample.valid, err)
		}
		if sample.valid && (len(doc.Components) != 0 || len(doc.Edges) != 0) {
			t.Fatalf("empty lock created packages: %#v", doc)
		}
	}
}

func TestBundlerConstraintMismatchAndUnknownFormsStayDistinct(t *testing.T) {
	for _, sample := range []struct {
		constraint string
		edges      int
		unknown    bool
	}{
		{"= 9.9.9", 0, false}, {"= 2.4.0", 1, false}, {"~> 2.0", 1, false},
		{">= 2.0, < 3.0", 1, false}, {"= 2.4.0.pre", 1, true},
	} {
		path := filepath.Join(t.TempDir(), "Gemfile.lock")
		data := "GEM\n  remote: https://gems.example.invalid/\n  specs:\n    core (1.2.3)\n      leaf (" + sample.constraint + ")\n    leaf (2.4.0)\n\nDEPENDENCIES\n  core\n"
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		doc, err := Collect(path, "test")
		if err != nil {
			t.Fatal(err)
		}
		packageEdges := 0
		for _, edge := range doc.Edges {
			if edge.From == "root" {
				continue
			}
			packageEdges++
			if edge.Condition != "" {
				t.Fatalf("constraint verification changed declaration presence: %#v", edge)
			}
		}
		if packageEdges != sample.edges {
			t.Fatalf("constraint %q: %#v", sample.constraint, doc.Edges)
		}
		unverified := false
		for _, issue := range doc.Coverage.Issues {
			unverified = unverified || issue.Code == "dependency_constraint_unverified"
		}
		if unverified != sample.unknown {
			t.Fatalf("wrong constraint verification coverage: %#v", doc.Coverage)
		}
		if (sample.edges == 0 || sample.unknown) && doc.Coverage.GraphState != "partial" {
			t.Fatalf("uncertainty lost: %#v", doc.Coverage)
		}
	}
}
