package integration_test

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestOCIPythonRecordedBundles(t *testing.T) {
	const site = "app/lib/python3.13/site-packages/"
	const parent = site + "outer-1.0.dist-info/"
	const child = "outer/private,libs/nested/inner-2.0.dist-info/METADATA"
	const contents = "Metadata-Version: 2.3\nName: inner\nVersion: 2.0\nRequires-Dist: global-only\n"
	sum := sha256.Sum256([]byte(contents))
	row := fmt.Sprintf("\"%s\",sha256=%s,%d\r\n", child, base64.RawURLEncoding.EncodeToString(sum[:]), len(contents))
	record := func(data string) ociTestEntry { return ociTestEntry{name: parent + "RECORD", data: []byte(data)} }
	for _, tc := range []struct {
		name  string
		upper []ociTestEntry
		want  bool
	}{
		{"recorded", nil, true},
		{"new_record", []ociTestEntry{record(row)}, true},
		{"wrong_hash", []ociTestEntry{record(strings.Replace(row, "sha256=", "sha256=X", 1))}, false},
		{"wrong_size", []ociTestEntry{record(strings.Replace(row, fmt.Sprintf(",%d", len(contents)), ",1", 1))}, false},
		{"unlisted", []ociTestEntry{record("outer-1.0.dist-info/RECORD,,\n")}, false},
		{"malformed_suffix", []ociTestEntry{record(row + "invalid_csv\n")}, false},
		{"duplicate", []ociTestEntry{record(row + row)}, false},
		{"conflicting_owner", []ociTestEntry{
			{name: site + "second-2.0.dist-info/METADATA", data: []byte("Metadata-Version: 2.3\nName: second\nVersion: 2.0\n")},
			{name: site + "second-2.0.dist-info/RECORD", data: []byte(row)},
		}, false},
		{"metadata_replaced", []ociTestEntry{{name: site + child, data: []byte(contents + "\n")}}, false},
		{"record_to_directory", []ociTestEntry{{name: parent + "RECORD/", typeflag: tar.TypeDir}}, false},
		{"metadata_to_directory", []ociTestEntry{{name: site + child + "/", typeflag: tar.TypeDir}}, false},
		{"owner_to_directory", []ociTestEntry{{name: parent + "METADATA/", typeflag: tar.TypeDir}}, false},
		{"parent_directory_update", []ociTestEntry{{name: parent, typeflag: tar.TypeDir}}, true},
		{"record_removed", []ociTestEntry{{name: parent + ".wh.RECORD"}}, false},
		{"parent_removed", []ociTestEntry{{name: parent + ".wh.METADATA"}}, false},
		{"child_removed", []ociTestEntry{{name: site + "outer/.wh.private,libs"}}, false},
		{"other_environment", []ociTestEntry{{name: parent + ".wh.RECORD"}, {name: "elsewhere/" + parent + "RECORD", data: []byte(row)}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := []ociTestEntry{
				{name: site + child, data: []byte(contents)},
				{name: site + "inner-2.0.dist-info/METADATA", data: []byte(contents)},
				{name: site + "global_only-1.0.dist-info/METADATA", data: []byte("Metadata-Version: 2.3\nName: global-only\nVersion: 1.0\n")},
				{name: parent + "METADATA", data: []byte("Metadata-Version: 2.3\nName: outer\nVersion: 1.0\n")},
				record("outer/__init__.py,,\n" + row + "outer-1.0.dist-info/RECORD,,\n"),
			}
			layers := []ociTestLayer{{entries: entries}}
			if tc.upper != nil {
				layers = append(layers, ociTestLayer{entries: tc.upper})
			}
			layout := ociTestLayout(t)
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "arm64", layers))
			doc, out, code := ociTestScan(t, layout)
			if code != 0 {
				t.Fatalf("scan: %d %s", code, out)
			}
			var owner, embedded, installed string
			for _, c := range doc.Components {
				if c.Name == "outer" {
					owner = c.ID
				}
				if c.Name != "inner" {
					continue
				}
				if strings.HasSuffix(c.Evidence[0].InputPath, "!/"+site+child) {
					if embedded != "" || c.PURL != "pkg:pypi/inner@2.0" || c.Evidence[0].InputDigest != fmt.Sprintf("sha256:%x", sum) || !strings.Contains(c.Context, "vendor=outer") {
						t.Fatalf("vendored identity: %#v", c)
					}
					embedded = c.ID
				} else {
					installed = c.ID
				}
			}
			if installed == "" || installed == embedded || (embedded != "") != tc.want {
				t.Fatalf("installed=%s embedded=%s issues=%v", installed, embedded, doc.Coverage.Issues)
			}
			if !tc.want {
				return
			}
			line := 2
			if tc.name == "new_record" {
				line = 1
			}
			links := 0
			for _, e := range doc.Edges {
				if e.From == embedded {
					t.Fatalf("linked private dependency into environment: %#v", e)
				}
				if e.To == embedded {
					links++
					if owner == "" || e.From != owner || e.Kind != "embedded" || !strings.HasSuffix(e.Evidence.InputPath, "!/"+parent+"RECORD") || e.Evidence.Line != line {
						t.Fatalf("wrong ownership evidence: %#v", e)
					}
				}
			}
			if links != 1 {
				t.Fatalf("expected one ownership edge, got %d", links)
			}
		})
	}
}
