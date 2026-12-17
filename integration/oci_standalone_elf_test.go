package integration_test

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// Legacy Go commands have no modern build info. Use only a line table
// and an optional main-package string symbol to test their identity.
func legacyCommandELF(source, symbol, version string) []byte {
	b := append(runtimeELFFixture([]byte(version+"\x00")), make([]byte, 0x600)...)
	le := binary.LittleEndian
	section := func(i int, name string, typ uint32, off uint64, body []byte) []byte {
		h := b[0x400+64*i:][:64]
		start := le.Uint64(b[0x460:])
		le.PutUint32(h, uint32(start))
		copy(b[0x300+start:], name+"\x00")
		le.PutUint64(b[0x460:], start+uint64(len(name)+1))
		le.PutUint32(h[4:], typ)
		le.PutUint64(h[24:], off)
		le.PutUint64(h[32:], uint64(len(body)))
		le.PutUint16(b[60:], uint16(i+1))
		copy(b[off:], body)
		return h
	}
	section(3, ".gopclntab", 1, 0x600, []byte("\x00main.main\x00/src/example.org/"+source+"\x00"))
	if symbol == "" {
		return b
	}
	section(4, ".strtab", 3, 0x700, []byte("\x00"+symbol+"\x00"))
	sym := make([]byte, 48)
	le.PutUint32(sym[24:], 1)
	le.PutUint16(sym[30:], 2)
	le.PutUint64(sym[40:], uint64(len(version)+1))
	h := section(5, ".symtab", 2, 0x800, sym)
	le.PutUint32(h[40:], 4)
	le.PutUint64(h[56:], 24)
	return b
}

func TestOCIStandaloneELFInventory(t *testing.T) {
	layout := ociTestLayout(t)
	files := []ociTestEntry{
		{name: "opt/tools/alpha", mode: 0755, data: legacyCommandELF("suite/cmd/alpha.go", "main.Version.str", "0.4.0")},
		{name: "bin/beta", mode: 0755, data: legacyCommandELF("beta/main.go", "main.buildVersion.str", "v0.6.1")},
		{name: "bin/unversioned", mode: 0755, data: legacyCommandELF("unversioned/main.go", "", "9.9.9")},
	}
	img := ociTestImage(t, layout, "linux", "arm64", []ociTestLayer{{entries: files}})
	ociTestIndex(t, layout, img)
	doc, out, code := ociTestScan(t, layout)
	want := map[string]string{"alpha": "0.4.0", "beta": "v0.6.1", "unversioned": ""}
	if code != 0 || len(doc.Components) != len(files) || len(doc.Edges) != len(files) || doc.Coverage.GraphState != "partial" || doc.Coverage.OriginState != "partial" || !hasOCICoverageIssue(doc, "standalone_elf_version_unavailable") {
		t.Fatalf("unexpected inventory %d %s %#v", code, out, doc)
	}
	for _, c := range doc.Components {
		if v, ok := want[c.Name]; !ok || c.Version != v || c.PURL != "" || len(c.Evidence) != 1 || c.Evidence[0].Pointer == "" || len(c.Hashes) != 1 {
			t.Fatalf("unexpected identity %#v", c)
		}
		for _, file := range files {
			if strings.HasSuffix(c.Evidence[0].InputPath, "!/"+file.name) && c.Hashes[0].Content == fmt.Sprintf("%x", sha256.Sum256(file.data)) {
				delete(want, c.Name)
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing file evidence: %v", want)
	}
}

func TestOCIStandaloneELFRequiresSurvivingEvidence(t *testing.T) {
	layout := ociTestLayout(t)
	alpha := legacyCommandELF("suite/cmd/alpha.go", "main.Version.str", "0.4.0")
	beta := legacyCommandELF("beta/main.go", "main.buildVersion.str", "v0.6.1")
	// A product banner, platform string and nearby version are insufficient.
	banner := runtimeELFFixture([]byte("\x00Welcome to the MySQL monitor.\x008.4.13\x00aarch64\x00Linux\x00%s  Ver %s for %s on %s (%s)\n\x00"))
	img := ociTestImage(t, layout, "linux", "arm64", []ociTestLayer{{entries: []ociTestEntry{
		{name: "bin/alpha", data: alpha, mode: 0755},
		{name: "bin/beta", data: beta, mode: 0755},
		{name: "tmp/beta", data: alpha, mode: 0755},
		{name: "bin/mysql", data: banner, mode: 0755},
		{name: "opt/other", data: banner, mode: 0755},
	}}, {entries: []ociTestEntry{
		{name: "bin/.wh.alpha"},
		{name: "bin/beta", data: []byte("#!/bin/sh\n"), mode: 0755},
	}}})
	ociTestIndex(t, layout, img)
	doc, out, code := ociTestScan(t, layout)
	if code != 0 || len(doc.Components) != 0 {
		t.Fatalf("unexpected final files: %s %#v", out, doc)
	}
}
