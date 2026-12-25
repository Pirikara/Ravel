package oci

import (
	"bytes"
	"encoding/binary"
	"runtime/debug"
	"testing"
)

func testELF64WithSectionNames() []byte {
	data := make([]byte, 208)
	copy(data, "\x7fELF")
	data[4], data[5], data[6] = 2, 1, 1
	binary.LittleEndian.PutUint64(data[40:48], 64)    // section table offset
	binary.LittleEndian.PutUint16(data[58:60], 64)    // section header size
	binary.LittleEndian.PutUint16(data[60:62], 2)     // section count
	binary.LittleEndian.PutUint16(data[62:64], 1)     // section-name index
	binary.LittleEndian.PutUint64(data[152:160], 192) // section-name data offset
	binary.LittleEndian.PutUint64(data[160:168], 16)  // section-name data size
	copy(data[192:], "\x00.shstrtab\x00")
	return data
}

func TestGoBuildInfoMagicStreamAcrossChunks(t *testing.T) {
	for _, test := range []struct {
		data []byte
		want bool
	}{
		{data: bytes.Repeat([]byte("x"), 70000), want: false},
		{data: append(append(bytes.Repeat([]byte("x"), (32<<10)-2), []byte(goBuildInfoMagic)...), bytes.Repeat([]byte("y"), 40000)...), want: true},
	} {
		found, err := hasGoBuildInfoMagic(bytes.NewReader(test.data), int64(len(test.data)))
		if err != nil || found != test.want {
			t.Fatalf("streamed Go marker detection incorrect: found=%t want=%t err=%v", found, test.want, err)
		}
	}
}

func TestGuardELFMetadataBoundsSectionNames(t *testing.T) {
	if err := guardELFMetadata(testELF64WithSectionNames()); err != nil {
		t.Fatalf("valid bounded ELF header rejected: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func([]byte)
	}{
		{name: "compressed_names", change: func(data []byte) { binary.LittleEndian.PutUint64(data[136:144], 0x800) }},
		{name: "oversized_names", change: func(data []byte) { binary.LittleEndian.PutUint64(data[160:168], maxELFSectionNames+1) }},
		{name: "truncated_section_table", change: func(data []byte) { binary.LittleEndian.PutUint64(data[40:48], 200) }},
		{name: "extended_index", change: func(data []byte) { binary.LittleEndian.PutUint16(data[62:64], 0xffff) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := testELF64WithSectionNames()
			test.change(data)
			if err := guardELFMetadata(data); err == nil {
				t.Fatal("malformed ELF metadata accepted")
			}
		})
	}
}

func TestInspectGoBinaryIgnoresELFWithoutBuildInfo(t *testing.T) {
	doc, recognized, err := inspectGoBinary(testELF64WithSectionNames(), "oci:sha256:test!/bin/native", "fixture", "bin/native")
	if err != nil || recognized || len(doc.Components) != 0 {
		t.Fatalf("ordinary ELF treated as Go binary: recognized=%t err=%v doc=%#v", recognized, err, doc)
	}
	if !isELFMagic([]byte("\x7fELF")) || isELFMagic([]byte("\x7fELX")) {
		t.Fatal("ELF magic detection incorrect")
	}
}

func TestGoCommandVersionBelongsToCmdGo(t *testing.T) {
	for _, tc := range []struct{ path, file, version, want string }{
		{"cmd/go", "bin/go", "go1.26.11", "1.26.11"},
		{"cmd/go", "bin/go.exe", "go1.27rc2", "1.27rc2"},
		{"cmd/gofmt", "bin/go", "go1.26.11", ""},
		{"example.org/tool", "bin/go", "go1.26.11", ""},
		{"cmd/go", "bin/go", "devel unknown", ""},
	} {
		doc, ok, err := goBuildInfoDocument(&debug.BuildInfo{Path: tc.path, GoVersion: tc.version}, "hash", "input", "fixture", tc.file)
		if err != nil || !ok {
			t.Fatal(err)
		}
		var found bool
		for _, c := range doc.Components {
			if c.Kind != "application" {
				continue
			}
			found = true
			if c.Version != tc.want || (c.Evidence[0].Pointer == "buildinfo/goVersion") != (tc.want != "") {
				t.Fatalf("%v: %+v", tc, c)
			}
		}
		if !found {
			t.Fatal("missing executable")
		}
	}
}

func TestGoBuildInfoLocalReplacements(t *testing.T) {
	for _, tc := range []struct {
		target, version string
	}{
		{"./local module", "(devel)"}, {"../fork", ""}, {"/build/checkout", "(devel)"}, {`..\fork`, "(devel)"}, {`C:\src\fork`, ""},
	} {
		t.Run(tc.target, func(t *testing.T) {
			info := &debug.BuildInfo{GoVersion: "go1.27.0", Deps: []*debug.Module{
				{Path: "example.org/lib", Version: "v1.2.3", Replace: &debug.Module{Path: tc.target, Version: tc.version}},
				{Path: "example.org/other", Version: "v1.0.0", Replace: &debug.Module{Path: "example.org/fork", Version: "v1.1.0"}},
			}}
			doc, ok, err := goBuildInfoDocument(info, "digest", "input", "fixture", "bin/app")
			if !ok || err != nil || len(doc.Components) != 4 || len(doc.Origins) != 1 {
				t.Fatalf("unexpected inventory: %v, %+v", err, doc.Components)
			}
			o := doc.Origins[0]
			if o.Kind != "local" || o.LocalPath != tc.target || o.Status != "declared" || o.Evidence.Pointer != "buildinfo/deps/0/replace" {
				t.Fatal(o)
			}
			for _, c := range doc.Components {
				switch c.Name {
				case "example.org/lib":
					if c.Version != "" || c.PURL != "" || c.PURLBasis != "" || c.ID != o.Occurrence {
						t.Fatal(c)
					}
				case "example.org/fork":
					if c.PURL != "pkg:golang/example.org/fork@v1.1.0" {
						t.Fatal(c)
					}
				case "app", "stdlib":
				default:
					t.Fatal(c)
				}
			}
		})
	}
}

func TestGoBuildInfoLocalReplacementIsolation(t *testing.T) {
	info := &debug.BuildInfo{GoVersion: "go1.27", Deps: []*debug.Module{
		{Path: "example.org/lib", Version: "(devel)"},
		{Path: "example.org/lib", Replace: &debug.Module{Path: "./local", Version: "(devel)"}},
		{Path: "example.org/lib", Replace: &debug.Module{Path: "./local", Version: "(devel)"}},
		{Path: "internal/lib", Replace: &debug.Module{Path: "./fork"}},
		{Path: "example.org/bad", Replace: &debug.Module{Path: "./other", Version: "v1.0.0"}},
		{Path: "example.org/bad", Replace: &debug.Module{Path: "../bad\npath"}},
		{Path: "example.org/bad", Replace: &debug.Module{Path: ""}},
		{Path: "not valid", Replace: &debug.Module{Path: "./other"}},
	}}
	doc, ok, err := goBuildInfoDocument(info, "digest", "input", "fixture", "bin/tool")
	if !ok || err != nil || len(doc.Components) != 5 || len(doc.Origins) != 2 || len(doc.Edges) != 5 {
		t.Fatalf("unexpected inventory: %v %+v", err, doc.Components)
	}
	var public, local, short bool
	for _, c := range doc.Components {
		switch c.Name {
		case "example.org/lib":
			if c.PURL == "pkg:golang/example.org/lib" {
				public = true
			} else if c.PURL == "" {
				local = true
			}
		case "internal/lib":
			short = c.PURL == ""
		}
	}
	if !public || !local || !short {
		t.Fatal(doc.Components)
	}
}

func TestLayerELFBudget(t *testing.T) {
	var budget layerELFBudget
	if budget.reserve(-1) || budget.reserve(0) || budget.reserve(maxOCIELFBytes+1) {
		t.Fatal("accepted invalid ELF size")
	}
	for i := 0; i < maxELFSpoolLayerBytes/maxOCIELFBytes; i++ {
		if !budget.reserve(maxOCIELFBytes) {
			t.Fatal("rejected large executable within spool budget")
		}
	}
	if budget.reserve(maxGoBinaryBytes + 1) {
		t.Fatal("exceeded spool budget")
	}
	for i := 0; i < maxELFBufferedLayerBytes/maxGoBinaryBytes; i++ {
		if !budget.reserve(maxGoBinaryBytes) {
			t.Fatal("spooling consumed the buffered budget")
		}
	}
	if budget.reserve(1) {
		t.Fatal("exceeded buffered budget")
	}
}
