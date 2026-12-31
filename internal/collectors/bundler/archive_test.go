package bundler

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gemFixture(t *testing.T, meta string, fill func(*tar.Writer)) []byte {
	t.Helper()
	var data, out bytes.Buffer
	gz := gzip.NewWriter(&data)
	members := tar.NewWriter(gz)
	if fill != nil {
		fill(members)
	}
	if err := members.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(&out)
	for _, m := range []struct {
		name string
		data []byte
	}{{"metadata", []byte(meta)}, {"data.tar.gz", data.Bytes()}} {
		if err := w.WriteHeader(&tar.Header{Name: m.name, Size: int64(len(m.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestGemPartialInventory(t *testing.T) {
	const header = "--- !ruby/object:Gem::Specification\nname: example\nversion: 1.0.0\n"
	child := gemFixture(t, header, nil)
	for _, n := range []int{0, 1, 10001} {
		var deps string
		var fill func(*tar.Writer)
		if n == 0 {
			fill = func(w *tar.Writer) {
				for i := 0; i < 65; i++ {
					name := fmt.Sprintf("lib/%02d.gem", i%64)
					if err := w.WriteHeader(&tar.Header{Name: name, Size: int64(len(child))}); err != nil {
						t.Fatal(err)
					}
					if _, err := w.Write(child); err != nil {
						t.Fatal(err)
					}
				}
			}
		} else if n == 1 {
			deps = "dependencies:\n- name: ok\n- name: ''\n"
		} else {
			deps = "dependencies:\n" + strings.Repeat("- name: example\n", n)
		}
		file := filepath.Join(t.TempDir(), "test.gem")
		if err := os.WriteFile(file, gemFixture(t, header+deps, fill), 0600); err != nil {
			t.Fatal(err)
		}
		doc, err := CollectArchive(file, "test")
		if err != nil {
			t.Fatal(err)
		}
		partial := false
		for _, issue := range doc.Coverage.Issues {
			partial = partial || issue.Code == "archive_inventory_partial"
		}
		if n == 0 && len(doc.Components) != 64 || n != 0 && len(doc.Components[0].ArchiveReferences) != min(10000, n) || !partial {
			t.Errorf("n=%d components=%d partial=%t", n, len(doc.Components), partial)
		}
	}
}

func TestGemArchivePreservesDependencyRequirement(t *testing.T) {
	const metadata = `--- !ruby/object:Gem::Specification
name: example
version: 1.0.0
dependencies:
- !ruby/object:Gem::Dependency
  name: target
  type: :runtime
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - '>='
      - !ruby/object:Gem::Version
        version: '1.2.3'
    - - '<'
      - !ruby/object:Gem::Version
        version: '2.0.0'
`
	file := filepath.Join(t.TempDir(), "test.gem")
	if err := os.WriteFile(file, gemFixture(t, metadata, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := CollectArchive(file, "test")
	if err != nil {
		t.Fatal(err)
	}
	refs := doc.Components[0].ArchiveReferences
	if len(refs) != 1 || refs[0].Requirement != ">= 1.2.3, < 2.0.0" || refs[0].Version != "" ||
		refs[0].Kind != "declared" || refs[0].Name != "target" || refs[0].Scope != "runtime" || len(doc.Edges) != 0 {
		t.Fatalf("unexpected dependency declaration or graph: %#v %#v", refs, doc.Edges)
	}
}

func TestGemArchiveRequirementFromLegacyFieldAndAliases(t *testing.T) {
	const header = `--- !ruby/object:Gem::Specification
name: example
version: 1.0.0
dependencies:
- !ruby/object:Gem::Dependency
  name: target
  type: :runtime
`
	const pairs = `    requirements:
    - - '>='
      - &version !ruby/object:Gem::Version
        version: '1.2.3'
    - - '!='
      - *version
`
	for _, tc := range []struct{ name, fields string }{
		{"legacy", "  version_requirements: !ruby/object:Gem::Requirement\n" +
			strings.Replace(pairs, "*version", "!ruby/object:Gem::Version {version: '1.2.3'}", 1)},
		{"alias", "  requirement: &req !ruby/object:Gem::Requirement\n" + pairs + "  version_requirements: *req\n"},
		{"legacy-alias", "  requirement: null\n  version_requirements: !ruby/object:Gem::Requirement\n" + pairs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "test.gem")
			if err := os.WriteFile(file, gemFixture(t, header+tc.fields, nil), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := CollectArchive(file, "test")
			if err != nil {
				t.Fatal(err)
			}
			refs := doc.Components[0].ArchiveReferences
			if len(refs) != 1 || refs[0].Requirement != ">= 1.2.3, != 1.2.3" || refs[0].Kind != "declared" {
				t.Fatalf("lost the archive declaration: %#v", refs)
			}
			for _, issue := range doc.Coverage.Issues {
				if issue.Code == "archive_inventory_partial" {
					t.Fatalf("valid requirement reported as partial: %#v", issue)
				}
			}
		})
	}
}
