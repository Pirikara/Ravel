package oci

import (
	"bytes"
	"encoding/binary"
	"runtime/debug"
	"testing"
)

func boundedPEFixture(optional uint16) []byte {
	b := make([]byte, 640)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[60:64], 128)
	copy(b[128:], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(b[134:136], 1)
	binary.LittleEndian.PutUint16(b[148:150], optional)
	magic, dirs := uint16(0x10b), 92
	if optional == 240 {
		magic, dirs = 0x20b, 108
	}
	binary.LittleEndian.PutUint16(b[152:154], magic)
	binary.LittleEndian.PutUint32(b[152+dirs:156+dirs], 16)
	s := 152 + int(optional)
	binary.LittleEndian.PutUint32(b[s+16:s+20], 32)
	binary.LittleEndian.PutUint32(b[s+20:s+24], 608)
	return b
}

func TestGuardLocalPEMetadata(t *testing.T) {
	for _, optional := range []uint16{224, 240} {
		b := boundedPEFixture(optional)
		if err := guardLocalGoBinaryMetadata(bytes.NewReader(b), b[:4], int64(len(b))); err != nil {
			t.Fatalf("valid PE optional size %d rejected: %v", optional, err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func([]byte)
	}{
		{"section_table", func(b []byte) { binary.LittleEndian.PutUint16(b[134:136], 65535) }},
		{"optional_header", func(b []byte) { binary.LittleEndian.PutUint16(b[148:150], 5000) }},
		{"symbol_table", func(b []byte) { binary.LittleEndian.PutUint32(b[144:148], 1<<24) }},
		{"section_data", func(b []byte) { binary.LittleEndian.PutUint32(b[408:412], 100000) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := boundedPEFixture(240)
			tc.change(b)
			if err := guardPEMetadata(bytes.NewReader(b), int64(len(b))); err == nil {
				t.Fatal("invalid PE table accepted")
			}
		})
	}
}

func TestGoBuildInfoRetainsUnversionedDependencies(t *testing.T) {
	info := &debug.BuildInfo{GoVersion: "go1.27.0", Deps: []*debug.Module{
		{Path: "github.com/example/development", Version: "(devel)"},
		{Path: "github.com/example/release", Version: "v1.2.3"},
		{Path: "github.com/example/invalid", Version: "invalid"},
	}}
	doc, found, err := goBuildInfoDocument(info, "test", "tool.exe", "fixture", "tool.exe")
	if err != nil || !found {
		t.Fatalf("build info: %v %v", found, err)
	}
	development, release := false, false
	for _, c := range doc.Components {
		switch c.Name {
		case "github.com/example/development":
			development = c.Version == "" && c.PURL == "pkg:golang/github.com/example/development"
		case "github.com/example/release":
			release = c.Version == "v1.2.3"
		case "github.com/example/invalid":
			t.Fatal("invalid version accepted")
		}
	}
	if !development || !release {
		t.Fatalf("known or unknown module identity lost: %#v", doc.Components)
	}
}
