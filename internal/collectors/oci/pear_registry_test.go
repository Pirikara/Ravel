package oci

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestPEARFields(t *testing.T) {
	const file = "opt/.registry/.channel.repo.example.invalid_stable/tool.reg"
	const base = `a:5:{s:4:"name";s:4:"Tool";s:7:"channel";s:27:"REPO.example.invalid/stable";s:7:"version";a:1:{s:7:"release";s:6:"2.0RC1";}s:7:"license";s:3:"MIT";s:5:"other";`
	const description = `説明";s:4:"name";s:6:"Hidden";`
	extra := fmt.Sprintf(`a:5:{i:0;N;i:1;b:1;i:2;d:1.5;s:4:"name";s:5:"Other";i:3;s:%d:"%s";}`, len(description), description)
	record := base + extra + "}"
	got, ok := pearFields(file, []byte(record))
	if !ok || got["name"] != "Tool" || got["version.release"] != "2.0RC1" || got["channel"] != "repo.example.invalid/stable" || got["license"] != "MIT" {
		t.Fatalf("fields = %v, valid = %v", got, ok)
	}
	for i := range len(record) {
		if _, ok := pearFields(file, []byte(record[:i])); ok {
			t.Fatalf("accepted record truncated to %d bytes", i)
		}
	}
	for _, bad := range []string{"opt/.registry/tool.reg", "opt/.registry/.channel.repo.example.invalid/tool.reg", strings.Replace(file, "tool.reg", "other.reg", 1)} {
		if _, ok := pearFields(bad, []byte(record)); ok {
			t.Fatalf("accepted inconsistent path %s", bad)
		}
	}
	for name, raw := range map[string]string{
		"trailing":     record + "N;",
		"duplicate":    strings.Replace(record, `s:5:"other";`, `s:4:"name";`, 1),
		"wrong length": strings.Replace(record, `s:4:"Tool"`, `s:3:"Tool"`, 1),
		"api only":     strings.Replace(record, `s:7:"release"`, `s:3:"api"`, 1),
		"flat key":     strings.Replace(record, `s:7:"version";a:1:{s:7:"release";s:6:"2.0RC1";}`, `s:15:"version.release";s:6:"2.0RC1";`, 1),
		"wrong count":  strings.Replace(record, "a:5:", "a:6:", 1),
		"deep":         base + strings.Repeat("a:1:{i:0;", 33) + "N;" + strings.Repeat("}", 34),
		"object":       base + `O:8:"stdClass":0:{}}`,
		"reference":    base + "R:2;}",
		"boolean":      base + "b:3;}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := pearFields(file, []byte(raw)); ok {
				t.Fatal("accepted invalid record")
			}
		})
	}
}

func TestPEARLength(t *testing.T) {
	for _, raw := range []string{":", "-1:x", "+1:x", "2:x", "1x:xx", "00000001:x", "4294967295:x"} {
		reader := pearReader(raw)
		if _, ok := reader.length(); ok || string(reader) != raw {
			t.Errorf("expected rejection without consuming %q", raw)
		}
	}
	for _, raw := range []string{"0:", "1:x", "3:字"} {
		reader := pearReader(raw)
		if n, ok := reader.length(); !ok || n != len(reader) {
			t.Errorf("wrong byte count for %q", raw)
		}
	}
}

func TestPEARLicenseCoverage(t *testing.T) {
	const prefix = `a:4:{s:4:"name";s:4:"Tool";s:7:"channel";s:13:"-repo.test/-a";s:7:"version";a:1:{s:7:"release";s:3:"1.0";}s:7:"license";`
	for _, license := range []string{"MIT", strings.Repeat("a", 1025), "a\x00b", "bad\xff"} {
		var doc model.Document
		raw := fmt.Appendf(nil, prefix+`s:%d:"%s";}`, len(license), license)
		collectPEARRegistration(&doc, ".registry/.channel.-repo.test_-a/tool.reg", imageSystemFile{data: raw})
		if len(doc.Components) != 1 || doc.Components[0].PURL != "pkg:generic/pear/-repo.test/-a/Tool@1.0" {
			t.Fatal(doc)
		}
		unresolved := 0
		for _, issue := range doc.Coverage.Issues {
			if issue.Code == "license_declaration_unresolved" && issue.Name == "Tool" {
				unresolved++
			}
		}
		if n := len(doc.Components[0].Licenses); n+unresolved != 1 || (n == 1) != (license == "MIT") {
			t.Fatal(doc)
		}
	}
}
