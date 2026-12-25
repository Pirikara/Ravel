package integration_test

import (
	"archive/tar"
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

const elfOwnerStatus = "Package: quartz-tools\nVersion: 4.0-2\nArchitecture: arm64\nStatus: install ok installed\n\n"
const elfOwnerTool = "usr/bin/quartz"
const elfOwnerInfo = "var/lib/dpkg/info/quartz-tools:arm64"

func scanOwnedELF(t *testing.T, arch string, layers ...[]ociTestEntry) model.Document {
	t.Helper()
	layout := ociTestLayout(t)
	var input []ociTestLayer
	for _, entries := range layers {
		if len(entries) > 0 {
			input = append(input, ociTestLayer{entries: entries})
		}
	}
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", arch, input))
	doc, out, code := ociTestScan(t, layout)
	if code != 0 {
		t.Fatalf("scan exited %d: %s", code, out)
	}
	return doc
}

func checkELFOwner(t *testing.T, doc model.Document, pkg string, merged bool, issue string) {
	t.Helper()
	var owner, match, file, standalone, reported, claim bool
	for _, c := range doc.Components {
		if c.Name == pkg {
			owner = true
			for _, e := range c.Evidence {
				match = match || e.Method == "matched-file-digest" && e.Pointer != "" && strings.HasPrefix(e.InputDigest, "sha256:")
				file = file || e.Collector == "standalone-elf" && strings.HasPrefix(e.InputDigest, "sha256:")
			}
		}
		if strings.HasPrefix(c.ID, "elf-package:") || strings.HasPrefix(c.ID, "standalone-elf:") {
			standalone = true
			for _, e := range c.Evidence {
				claim = claim || e.Method == "recorded-file-owner"
			}
		}
	}
	for _, i := range doc.Coverage.Issues {
		if strings.HasPrefix(i.Code, "standalone_elf_owner") || i.Code == "standalone_elf_digest_mismatch" {
			if i.Code != issue {
				t.Errorf("unexpected ownership issue %+v", i)
			}
			reported = true
		}
	}
	wantClaim := issue == "standalone_elf_digest_mismatch" || issue == "standalone_elf_owner_unverified"
	if !owner || match != merged || file != merged || standalone == merged || reported != (issue != "") || claim != wantClaim {
		t.Fatalf("owner=%t match=%t file=%t standalone=%t reported=%t claim=%t, issues=%+v", owner, match, file, standalone, reported, claim, doc.Coverage.Issues)
	}
}

func TestOCIELFDPKGOwnership(t *testing.T) {
	data := metadataELF(t, `{"name":"build-suite","version":"4.0","type":"deb"}`, 0)
	tool := ociTestEntry{name: elfOwnerTool, mode: 0755, data: data}
	status := ociTestEntry{name: "var/lib/dpkg/status", data: []byte(elfOwnerStatus)}
	list := ociTestEntry{name: elfOwnerInfo + ".list", data: []byte("/usr\n/" + elfOwnerTool + "\n")}
	sum := ociTestEntry{name: elfOwnerInfo + ".md5sums", data: fmt.Appendf(nil, "%x  %s\n", md5.Sum(data), elfOwnerTool)}
	largeList := ociTestEntry{name: list.name, data: append(bytes.Repeat([]byte("/usr/share/data/entry\n"), 55000), list.data...)}
	largeSums := ociTestEntry{name: sum.name, data: append(bytes.Repeat([]byte("00000000000000000000000000000000  usr/share/data/entry\n"), 22000), sum.data...)}
	base := []ociTestEntry{status, list, sum, tool}
	other := ociTestEntry{name: status.name, data: []byte(elfOwnerStatus + strings.Replace(elfOwnerStatus, "quartz-tools", "other", 1))}
	alias := ociTestEntry{name: "bin", typeflag: tar.TypeSymlink, linkname: "usr/bin"}
	shortList := ociTestEntry{name: list.name, data: []byte("/bin/quartz\n")}
	shortSum := ociTestEntry{name: sum.name, data: bytes.Replace(sum.data, []byte("usr/"), nil, 1)}
	const missing = "standalone_elf_owner_unverified"
	for _, tt := range []struct {
		name         string
		lower, upper []ociTestEntry
		merged       bool
		issue        string
	}{
		{"exact", base, nil, true, ""},
		{"large ownership records", []ociTestEntry{status, largeList, largeSums, tool}, nil, true, ""},
		{"later metadata", []ociTestEntry{tool}, base[:3], true, ""},
		{"checksum alone", []ociTestEntry{status, tool, sum}, nil, true, ""},
		{"status fragment", []ociTestEntry{{name: "var/lib/dpkg/status.d/quartz-tools", data: status.data}, {name: "var/lib/dpkg/status.d/quartz-tools.md5sums", data: sum.data}, tool}, nil, true, ""},
		{"statusless fragment", []ociTestEntry{{name: "var/lib/dpkg/status.d/quartz-tools", data: []byte(strings.Replace(elfOwnerStatus, "Status: install ok installed\n", "", 1))}, {name: "var/lib/dpkg/status.d/quartz-tools.md5sums", data: sum.data}, tool}, nil, false, ""},
		{"merged usr", []ociTestEntry{status, shortList, shortSum, alias, tool}, nil, true, ""},
		{"no alias", []ociTestEntry{status, shortList, shortSum, tool}, nil, false, ""},
		{"no metadata", []ociTestEntry{status, tool}, nil, false, ""},
		{"deleted sums", base, []ociTestEntry{{name: "var/lib/dpkg/info/.wh.quartz-tools:arm64.md5sums"}}, false, missing},
		{"replaced by directory", base, []ociTestEntry{{name: sum.name, typeflag: tar.TypeDir}}, false, missing},
		{"old checksum", base, []ociTestEntry{{name: list.name, data: []byte("/usr/bin/other\n")}}, false, ""},
		{"overwritten ELF", base, []ociTestEntry{{name: tool.name, mode: 0755, data: append(bytes.Clone(data), 0)}}, false, "standalone_elf_digest_mismatch"},
		{"exceeded limit", base, []ociTestEntry{{name: sum.name, data: make([]byte, (1<<20)+1)}}, false, "standalone_elf_ownership_scan_limited"},
		{"conflicting alias", base, []ociTestEntry{alias, other, {name: "var/lib/dpkg/info/other.list", data: shortList.data}}, false, "standalone_elf_owner_ambiguous"},
		{"deleted ownership directory", base, []ociTestEntry{{name: "var/lib/dpkg/.wh.info"}}, false, ""},
		{"wrong architecture", base, []ociTestEntry{{name: status.name, data: bytes.Replace(status.data, []byte("arm64"), []byte("amd64"), 1)}}, false, ""},
		{"ambiguous", base, []ociTestEntry{other, {name: "var/lib/dpkg/info/other.list", data: list.data}}, false, "standalone_elf_owner_ambiguous"},
		{"unconfirmed status", base, []ociTestEntry{{name: status.name, data: []byte(strings.Replace(elfOwnerStatus, "Status: install ok installed\n", "", 1))}}, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc := scanOwnedELF(t, "arm64", tt.lower, tt.upper)
			checkELFOwner(t, doc, "quartz-tools", tt.merged, tt.issue)
			if tt.merged && (len(doc.Components) != 1 || len(doc.Edges) != 1 || doc.Edges[0].Kind != "installed" || doc.Components[0].Version != "4.0-2" || len(doc.Components[0].Hashes) != 0) {
				t.Fatal("installed package identity changed")
			}
		})
	}
}

func TestOCIELFAPKOwnership(t *testing.T) {
	data := metadataELF(t, `{"name":"build-suite","version":"4.0"}`, 0)
	s1, s2 := sha1.Sum(data), sha256.Sum256(data)
	for _, tt := range []struct {
		name, flags string
		digest      []byte
		issue       string
	}{
		{"sha1", "", s1[:], ""},
		{"sha256-160", "f:S\n", s2[:20], ""},
		{"different bytes", "", s2[:20], "standalone_elf_digest_mismatch"},
		{"missing", "", nil, "standalone_elf_owner_unverified"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := "P:quartz-tools\nV:4.0-r2\nA:aarch64\n" + tt.flags + "F:usr/bin\nR:quartz\na:0:0:755\n"
			if tt.digest != nil {
				db += "Z:Q1" + base64.StdEncoding.EncodeToString(tt.digest) + "\n"
			}
			doc := scanOwnedELF(t, "arm64", []ociTestEntry{{name: "lib/apk/db/installed", data: []byte(db + "R:other\n\n")}, {name: elfOwnerTool, mode: 0755, data: data}})
			checkELFOwner(t, doc, "quartz-tools", tt.issue == "", tt.issue)
			for _, i := range doc.Coverage.Issues {
				if i.Code == "apk_package_unhealthy" {
					t.Fatal("checksum flag marked package unhealthy")
				}
			}
		})
	}
}

func TestOCIELFRPMOwnership(t *testing.T) {
	data := metadataELF(t, `{"name":"suite","version":"1","type":"rpm"}`, 0)
	db := rpmFixtureDatabase(t, "rpm-sqlite-constraints")
	// Replace only the fixture provider's file digest, retaining its RPM header.
	old := []byte("e80b71cd14d3cbd65f4173abcbfcf01a545dbca32a72d575108b553a648cc96f")
	if bytes.Count(db, old) != 1 {
		t.Fatal("unexpected RPM fixture")
	}
	for _, match := range []bool{false, true} {
		payload := db
		issue := "standalone_elf_digest_mismatch"
		if match {
			payload = bytes.Replace(db, old, fmt.Appendf(nil, "%x", sha256.Sum256(data)), 1)
			issue = ""
		}
		doc := scanOwnedELF(t, "arm64", []ociTestEntry{{name: "usr/lib/sysimage/rpm/rpmdb.sqlite", data: payload}, {name: "usr/share/ravel-fixture/tool", mode: 0755, data: data}})
		checkELFOwner(t, doc, "ravel-fixture-file-provider", match, issue)
	}
}

func TestOCIELFOwnedLibrary(t *testing.T) {
	const lib = "opt/product/lib/libquartz.so.16.9.1"
	data := metadataELF(t, "", elf.DT_SONAME)
	doc := scanOwnedELF(t, "arm64", []ociTestEntry{
		{name: lib, data: data},
		{name: "opt/product/lib/pkgconfig/quartz.pc", data: []byte("libdir=/opt/product/lib\nName: Quartz\nVersion: 3.7.2\nLibs: -L/opt/product/lib -lquartz\n")},
		{name: "var/lib/dpkg/status", data: []byte(elfOwnerStatus)},
		{name: elfOwnerInfo + ".md5sums", data: fmt.Appendf(nil, "%x  %s\n", md5.Sum(data), lib)},
	})
	checkELFOwner(t, doc, "quartz-tools", true, "")
	for _, e := range doc.Components[0].Evidence {
		if e.Method == "pkg-config" {
			return
		}
	}
	t.Fatal("pkg-config evidence lost")
}

func TestOCIELFOwnershipKeepsGoBuildInfo(t *testing.T) {
	data, _, _ := ociGoBinaryFixture(t)
	data = withPackageNotes(data, `{"name":"suite","version":"4.5.6"}`)
	doc := scanOwnedELF(t, "amd64", []ociTestEntry{
		{name: elfOwnerTool, mode: 0755, data: data},
		{name: "var/lib/dpkg/status", data: []byte(strings.Replace(elfOwnerStatus, "arm64", "amd64", 1))},
		{name: "var/lib/dpkg/info/quartz-tools.md5sums", data: fmt.Appendf(nil, "%x  %s\n", md5.Sum(data), elfOwnerTool)},
	})
	checkELFOwner(t, doc, "quartz-tools", true, "")
	for _, c := range doc.Components {
		if c.Kind == "application" {
			return
		}
	}
	t.Fatal("Go build information lost")
}

func TestOCIELFOwnershipIsPerFile(t *testing.T) {
	data := metadataELF(t, `{"name":"suite","version":"4.5.6"}`, 0)
	doc := scanOwnedELF(t, "arm64", []ociTestEntry{
		{name: elfOwnerTool, mode: 0755, data: data},
		{name: "opt/tools/copied", mode: 0755, data: data},
		{name: "var/lib/dpkg/status", data: []byte(elfOwnerStatus)},
		{name: elfOwnerInfo + ".md5sums", data: fmt.Appendf(nil, "%x  %s\n", md5.Sum(data), elfOwnerTool)},
	})
	if len(doc.Components) != 2 || len(doc.Edges) != 2 {
		t.Fatal("the independent copy must remain visible")
	}
	for _, c := range doc.Components {
		want := elfOwnerTool
		if c.Name == "suite" {
			want = "opt/tools/copied"
		}
		var count int
		for _, ev := range c.Evidence {
			if ev.Collector != "standalone-elf" {
				continue
			}
			count++
			if !strings.HasSuffix(ev.InputPath, "!/"+want) {
				t.Fatalf("%s has evidence for the wrong copy: %+v", c.Name, ev)
			}
		}
		if count != 1 {
			t.Fatalf("%s has %d file observations", c.Name, count)
		}
	}
}
