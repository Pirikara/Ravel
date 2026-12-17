package integration_test

import (
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"
)

// Attach a small section table to an authored Linux ELF64 header. The
// executable name is deliberately independent of all metadata in the body.
func metadataELF(t *testing.T, note string, tag elf.DynTag) []byte {
	t.Helper()
	b := append(runtimeELFFixture([]byte("1.2.3")), make([]byte, 1024)...)
	le := binary.LittleEndian
	section := func(num int, title string, typ elf.SectionType, offset int, body []byte) []byte {
		h := b[0x400+64*num:][:64]
		start := le.Uint64(b[0x460:])
		le.PutUint32(h, uint32(start))
		copy(b[0x300+start:], title+"\x00")
		le.PutUint64(b[0x460:], start+uint64(len(title)+1))
		le.PutUint32(h[4:], uint32(typ))
		le.PutUint64(h[8:], uint64(elf.SHF_ALLOC))
		le.PutUint64(h[24:], uint64(offset))
		le.PutUint64(h[32:], uint64(len(body)))
		le.PutUint16(b[60:], uint16(num+1))
		copy(b[offset:], body)
		return h
	}
	if note != "" {
		data := make([]byte, 16+(len(note)+4)&^3)
		le.PutUint32(data, 4)
		le.PutUint32(data[4:], uint32(len(note)+1))
		le.PutUint32(data[8:], 0xcafe1a7e)
		copy(data[12:], "FDO\x00"+note)
		h := section(3, ".note.package", elf.SHT_NOTE, 0x600, data)
		le.PutUint64(h[48:], 4)
	} else {
		le.PutUint16(b[16:], uint16(elf.ET_DYN))
		section(3, ".dynstr", elf.SHT_STRTAB, 0x600, []byte("\x00libquartz.so.16\x00"))
		dyn := make([]byte, 32)
		le.PutUint64(dyn, uint64(tag))
		le.PutUint64(dyn[8:], 1)
		h := section(4, ".dynamic", elf.SHT_DYNAMIC, 0x700, dyn)
		le.PutUint32(h[40:], 3)
		le.PutUint64(h[56:], 16)
	}
	return b
}

func TestOCIPackageNotesIdentifyBuildPackage(t *testing.T) {
	const record = `{"name":"example-suite","version":"4.7-2","type":"rpm","architecture":"aarch64","extra":{"x":1}}`
	exe := func(name, note string) ociTestEntry {
		return ociTestEntry{name: name, mode: 0755, data: metadataELF(t, note, 0)}
	}
	bad := exe("bin/spoof", record)
	bad.data[0x608] = 0
	layout := ociTestLayout(t)
	img := ociTestImage(t, layout, "linux", "arm64", []ociTestLayer{{entries: []ociTestEntry{
		exe("bin/renamed", record), exe("opt/tools/another", record), exe("bin/missing", record), bad,
		exe("bin/duplicate", `{"name":"first","name":"second","version":"1.2.3"}`),
		exe("bin/no-version", `{"name":"unknown"}`),
	}}, {entries: []ociTestEntry{{name: "bin/.wh.missing"}}}})
	ociTestIndex(t, layout, img)
	doc, out, code := ociTestScan(t, layout)
	if code != 0 || len(doc.Components) != 1 || len(doc.Edges) != 1 || doc.Edges[0].Kind != "observed" {
		t.Fatalf("unexpected build inventory %s %#v", out, doc)
	}
	c := doc.Components[0]
	if c.Name != "example-suite" || c.Version != "4.7-2" || c.PURL != "" || len(c.Hashes) > 0 || len(c.Evidence) != 2 {
		t.Fatalf("bad note evidence: %#v", c)
	}
	for _, ev := range c.Evidence {
		if ev.Method != "package-note" || !strings.HasPrefix(ev.InputDigest, "sha256:") || !(strings.HasSuffix(ev.InputPath, "/renamed") || strings.HasSuffix(ev.InputPath, "/another")) {
			t.Fatalf("unexpected source: %#v", ev)
		}
	}
}

func TestOCISharedObjectRequiresCorroboration(t *testing.T) {
	const lib = "opt/product/lib/libquartz.so.16.9.1"
	const pc = "opt/product/lib/pkgconfig/quartz.pc"
	const record = "prefix=/opt/product\nexec_prefix=${prefix}\nlibdir=${exec_prefix}/lib\nName: Quartz\nVersion: 3.7.2\nLibs: -L${libdir} -lquartz\n"
	so := ociTestEntry{name: lib, data: metadataELF(t, "", elf.DT_SONAME)}
	file := ociTestEntry{name: pc, data: []byte(record)}
	for _, tt := range []struct {
		name         string
		lower, upper []ociTestEntry
		want         int
	}{
		{"paired", []ociTestEntry{so, file}, nil, 1},
		{"order", []ociTestEntry{file, so}, nil, 1},
		{"orphan", []ociTestEntry{file}, nil, 0},
		{"abi only", []ociTestEntry{so}, nil, 0},
		{"dependency", []ociTestEntry{file, {name: lib, data: metadataELF(t, "", elf.DT_NEEDED)}}, nil, 0},
		{"mismatched target", []ociTestEntry{so, {name: pc, data: []byte(strings.ReplaceAll(record, "-lquartz", "-lother"))}}, nil, 0},
		{"different directory", []ociTestEntry{file, {name: "usr/lib/libquartz.so.16", data: so.data}}, nil, 0},
		{"multiple releases", []ociTestEntry{file, so, {name: lib + "2", data: so.data}}, nil, 0},
		{"two descriptions", []ociTestEntry{so, file, {name: "opt/product/lib/pkgconfig/libquartz.pc", data: file.data}}, nil, 0},
		{"removed metadata", []ociTestEntry{so, file}, []ociTestEntry{{name: "opt/product/lib/pkgconfig/.wh.quartz.pc"}}, 0},
		{"removed library", []ociTestEntry{so, file}, []ociTestEntry{{name: "opt/product/lib/.wh.libquartz.so.16.9.1"}}, 0},
		{"replaced library", []ociTestEntry{so, file}, []ociTestEntry{so}, 0},
		{"replaced metadata", []ociTestEntry{so, file}, []ociTestEntry{file}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			layers := []ociTestLayer{{entries: tt.lower}}
			if tt.upper != nil {
				layers = append(layers, ociTestLayer{entries: tt.upper})
			}
			layout := ociTestLayout(t)
			img := ociTestImage(t, layout, "linux", "arm64", layers)
			ociTestIndex(t, layout, img)
			doc, out, code := ociTestScan(t, layout)
			if code != 0 || len(doc.Components) != tt.want {
				t.Fatalf("unexpected inventory %s %#v", out, doc)
			}
			for _, c := range doc.Components {
				if c.Name != "libquartz" || c.Kind != "library" || c.Version != "3.7.2" || len(c.Evidence) != 2 || len(c.Hashes) != 1 || c.PURL != "" {
					t.Fatalf("bad association: %#v", c)
				}
			}
		})
	}
}
