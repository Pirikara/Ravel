package integration_test

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// A minimal aarch64 ELF with a DT_NEEDED entry and a compiler build stamp.
func rustcLauncherFixture(release, needed string) []byte {
	data := runtimeELFFixture(nil)
	data = append(data, make([]byte, 0x80)...)
	names := "\x00.shstrtab\x00.dynstr\x00.dynamic\x00.comment\x00"
	copy(data[0x300:], names)
	binary.LittleEndian.PutUint16(data[60:], 5)
	binary.LittleEndian.PutUint64(data[0x460:], uint64(len(names)))
	add := func(index int, name string, kind elf.SectionType, offset int, payload []byte) {
		h := data[0x400+index*64:]
		binary.LittleEndian.PutUint32(h, uint32(strings.Index(names, name)))
		binary.LittleEndian.PutUint32(h[4:], uint32(kind))
		binary.LittleEndian.PutUint64(h[24:], uint64(offset))
		binary.LittleEndian.PutUint64(h[32:], uint64(len(payload)))
		copy(data[offset:], payload)
	}
	add(2, ".dynstr", elf.SHT_STRTAB, 0x100, []byte("\x00"+needed+"\x00"))
	dyn := make([]byte, 32)
	binary.LittleEndian.PutUint64(dyn, uint64(elf.DT_NEEDED))
	binary.LittleEndian.PutUint64(dyn[8:], 1)
	add(3, ".dynamic", elf.SHT_DYNAMIC, 0x180, dyn)
	binary.LittleEndian.PutUint32(data[0x4e8:], 2)
	add(4, ".comment", elf.SHT_PROGBITS, 0x200, []byte("rustc version "+release+"\x00"))
	return data
}

func TestOCIRustcToolchainRequiresCorroboratedFinalFiles(t *testing.T) {
	const root = "opt/rustup/toolchains/stable/"
	const mpath = root + "lib/rustlib/multirust-channel-manifest.toml"
	const bpath = root + "bin/rustc"
	const release = "1.91.1 (ed61e7d7e 2025-11-07)"
	const driver = "librustc_driver-2230d21f80b2f707.so"
	manifest := ociTestEntry{name: mpath, data: []byte("manifest-version = \"2\"\n[pkg.rustc]\nversion = \"" + release + "\"\n")}
	launcher := ociTestEntry{name: bpath, data: rustcLauncherFixture(release, driver), mode: 0755}
	lib := runtimeELFFixture(nil)
	binary.LittleEndian.PutUint16(lib[16:], uint16(elf.ET_DYN))
	// An uncompressed table with a legacy section name is sufficient to
	// exercise the rejection, without creating a compressed test payload.
	alternateNames := bytes.Replace(launcher.data, []byte(".dynstr\x00"), []byte(".zdebug\x00"), 1)
	library := ociTestEntry{name: root + "lib/" + driver, data: lib, mode: 0644}
	for _, tc := range []struct {
		name         string
		lower, upper []ociTestEntry
		want         bool
	}{
		{"split_layers", []ociTestEntry{launcher, library}, []ociTestEntry{manifest}, true},
		{"gnu_launcher_with_debug_data", []ociTestEntry{manifest, library, {name: bpath, data: append(bytes.Clone(launcher.data), make([]byte, 2300000)...), mode: 0755}}, nil, true},
		{"oversized_launcher", []ociTestEntry{manifest, library, {name: bpath, data: append(bytes.Clone(launcher.data), make([]byte, (8<<20)+1-len(launcher.data))...), mode: 0755}}, nil, false},
		{"missing_linked_driver", []ociTestEntry{manifest, launcher}, nil, false},
		{"driver_removed", []ociTestEntry{manifest, launcher, library}, []ociTestEntry{{name: root + "lib/.wh." + driver}}, false},
		{"legacy_section_name", []ociTestEntry{manifest, library, {name: bpath, data: alternateNames, mode: 0755}}, nil, false},
		{"invalid_driver", []ociTestEntry{manifest, launcher, {name: library.name, data: []byte("not a shared library")}}, nil, false},
		{"manifest_only", []ociTestEntry{manifest}, nil, false},
		{"launcher_only", []ociTestEntry{launcher}, nil, false},
		{"stdlib_only", []ociTestEntry{manifest, {name: root + "lib/rustlib/libstd.so", data: launcher.data}}, nil, false},
		{"other_sysroot", []ociTestEntry{manifest, {name: "opt/other/bin/rustc", data: launcher.data, mode: 0755}}, nil, false},
		{"different_stamp", []ociTestEntry{launcher, library, {name: mpath, data: bytes.ReplaceAll(manifest.data, []byte("ed61e7d7e"), []byte("aabbccdde"))}}, nil, false},
		{"not_executable", []ociTestEntry{manifest, library, {name: bpath, data: launcher.data, mode: 0644}}, nil, false},
		{"unrelated_elf", []ociTestEntry{manifest, library, {name: bpath, data: rustcLauncherFixture(release, "libexample.so"), mode: 0755}}, nil, false},
		{"removed_launcher", []ociTestEntry{manifest, launcher, library}, []ociTestEntry{{name: root + "bin/.wh.rustc"}}, false},
		{"removed_manifest", []ociTestEntry{manifest, launcher, library}, []ociTestEntry{{name: root + "lib/.wh.rustlib"}}, false},
		{"replaced_launcher", []ociTestEntry{manifest, launcher, library}, []ociTestEntry{{name: bpath, typeflag: tar.TypeSymlink, linkname: "rustup"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layout := ociTestLayout(t)
			layers := []ociTestLayer{{entries: tc.lower}}
			if len(tc.upper) > 0 {
				layers = append(layers, ociTestLayer{entries: tc.upper})
			}
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "arm64", layers))
			doc, out, code := ociTestScan(t, layout)
			if code != 0 {
				t.Fatal(out)
			}
			if tc.name == "oversized_launcher" && (!hasOCICoverageIssue(doc, "rustc_launcher_scan_limited") || doc.Coverage.GraphState != "partial") {
				t.Fatalf("missing size-limit coverage: %+v", doc.Coverage)
			}
			var launcherDigest string
			for _, entry := range tc.lower {
				if entry.name == bpath {
					launcherDigest = fmt.Sprintf("%x", sha256.Sum256(entry.data))
				}
			}
			found := 0
			for _, c := range doc.Components {
				if c.Name != "rustc" {
					continue
				}
				found++
				if c.Version != "1.91.1" || c.PURL != "pkg:generic/rustc@1.91.1" || len(c.Evidence) != 3 || len(c.Hashes) != 1 || c.Hashes[0].Content != launcherDigest {
					t.Fatalf("wrong compiler: %+v", c)
				}
				locations := map[string]string{}
				for _, ev := range c.Evidence {
					locations[ev.Pointer] = ev.InputPath
				}
				if !strings.HasSuffix(locations["pkg.rustc.version"], "!/"+mpath) || !strings.HasSuffix(locations["elf/.comment"], "!/"+bpath) || !strings.HasSuffix(locations["elf/header"], "!/"+library.name) {
					t.Fatal(locations)
				}
			}
			if (found == 1) != tc.want || found > 1 {
				t.Fatalf("compiler count %d: %+v", found, doc.Coverage)
			}
		})
	}
}
