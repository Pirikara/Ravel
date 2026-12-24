package integration_test

import (
	"archive/tar"
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/export"
)

func pearRecord(name, channel, release string) []byte {
	field := func(v string) string { return fmt.Sprintf(`s:%d:"%s";`, len(v), v) }
	return []byte(`a:5:{s:4:"name";` + field(name) + `s:7:"channel";` + field(channel) +
		`s:7:"version";a:2:{s:3:"api";s:5:"1.0.0";s:7:"release";` + field(release) + `}` +
		`s:7:"license";a:1:{s:8:"_content";s:3:"MIT";}s:3:"old";a:1:{s:7:"version";s:5:"0.0.1";}}`)
}

func TestOCIPearRegistrations(t *testing.T) {
	const dir = "opt/php/.registry/"
	const pecl = dir + ".channel.pecl.php.net/"
	layout := ociTestLayout(t)
	image := ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{
		{entries: []ociTestEntry{
			{name: dir + "tool.reg", data: pearRecord("Tool", "pear.php.net", "1.1.0")},
			{name: pecl + "tool.reg", data: pearRecord("Tool", "pecl.php.net", "1.1.0")},
			{name: dir + "gone.reg", data: pearRecord("Gone", "pear.php.net", "2.0.0")},
			{name: dir + "link.reg", data: pearRecord("Link", "pear.php.net", "2.0.0")},
		}},
		{gzip: true, entries: []ociTestEntry{
			{name: dir + "tool.reg", data: pearRecord("Tool", "pear.php.net", "1.1.1")},
			{name: dir + ".wh.gone.reg"},
			{name: dir + "link.reg", typeflag: tar.TypeSymlink, linkname: "tool.reg"},
			{name: dir + "tool.reg.bak", data: pearRecord("Old", "pear.php.net", "2.0.0")},
			{name: dir + "partial.reg", data: []byte(`a:1:{s:4:"name";`)},
			{name: dir + ".channel.repo.example.invalid/tool.reg", data: pearRecord("Tool", "repo.example.invalid", "1.1.1")},
		}},
	})
	ociTestIndex(t, layout, image)
	doc, out, code := ociTestScan(t, layout)
	if code != 0 || len(doc.Components) != 3 || len(doc.Edges) != 3 || len(doc.Origins) != 3 || len(doc.Development) != 0 {
		t.Fatalf("exit=%d %s %+v", code, out, doc.Coverage)
	}
	want := map[string]string{"pear.php.net": "1.1.1", "pecl.php.net": "1.1.0", "repo.example.invalid": "1.1.1"}
	cdx, err := export.CycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	spdx, err := export.SPDX23(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Origins {
		version, ok := want[o.Target]
		if !ok || o.Kind != "registry_identity" || o.Status != "recorded_in_install_metadata" || o.SafeURL != "" || o.Evidence.Pointer != "/channel" {
			t.Fatal(o)
		}
		delete(want, o.Target)
		identity := "pkg:generic/pear/" + o.Target + "/Tool@" + version
		matched := false
		for _, c := range doc.Components {
			if c.ID != o.Occurrence {
				continue
			}
			matched = c.Name == "Tool" && c.Version == version && c.PURL == identity && len(c.Licenses) == 1 && c.Licenses[0].Value == "MIT" && len(c.Evidence) == 1 && c.Evidence[0].InputDigest == o.Evidence.InputDigest && strings.HasPrefix(c.Evidence[0].InputPath, "oci:sha256:")
		}
		if !matched || !bytes.Contains(cdx, []byte(identity)) || !bytes.Contains(spdx, []byte(identity)) {
			t.Fatal(identity, doc.Components)
		}
	}
	issues := map[string]bool{}
	for _, i := range doc.Coverage.Issues {
		issues[i.Code] = true
	}
	if !issues["pear_registry_invalid"] || !issues["pear_registry_unsupported"] || doc.Coverage.GraphState != "partial" || doc.Coverage.OriginState != "partial" {
		t.Fatal(doc.Coverage)
	}
	assertDevelopmentExports(t, doc)
}
