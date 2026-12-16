package common

import (
	"archive/tar"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestEmbeddedDescriptorLimits(t *testing.T) {
	var files ArchiveFiles
	read := func(name string, size int64, r *strings.Reader) {
		files.ReadTar(name, &tar.Header{Size: size, Typeflag: tar.TypeReg}, r, MaxArchiveDescriptors)
	}
	read("dup", 3, strings.NewReader("one"))
	read("dup", 3, strings.NewReader("two"))
	read("large", 3<<20, strings.NewReader("x"))
	read("short", 4, strings.NewReader("two"))
	read("ok", 2, strings.NewReader("ok"))
	if !files.Partial || files.Data["dup"] != nil || files.Data["large"] != nil || files.Data["short"] != nil || string(files.Data["ok"]) != "ok" {
		t.Fatal(files)
	}
	files.total = 16 << 20
	read("over", 1, strings.NewReader("x"))
	if files.Data["over"] != nil {
		t.Fatal("aggregate budget ignored")
	}
}

func TestPayloadBudget(t *testing.T) {
	files := ArchiveFiles{PayloadBudget: 64 << 20}
	if !files.reserve("one.jar", 22<<20, true, 64) || !files.reserve("two.jar", 22<<20, true, 64) || files.reserve("three.jar", 22<<20, true, 64) || !files.Partial {
		t.Fatal("binary budget must span all members")
	}
	var invalid ArchiveFiles
	invalid.ReadTar("short", &tar.Header{Typeflag: tar.TypeReg, Size: 4}, strings.NewReader("abc"), 64)
	invalid.ReadTar("long", &tar.Header{Typeflag: tar.TypeReg, Size: 3}, strings.NewReader("abcd"), 64)
	if !invalid.Partial || invalid.Data["long"] != nil || invalid.Data["short"] != nil {
		t.Fatal(invalid)
	}
}

func TestNestedPackageOccurrenceIdentity(t *testing.T) {
	doc := NewDocument("input", "sample", "nuget-archive", nil)
	doc.Components = []model.Component{{ID: "outer", Kind: "package", Evidence: []model.Evidence{{InputPath: "input", InputDigest: "digest"}}}}
	files := ArchiveFiles{Data: map[string][]byte{"b.nupkg": {1}, "a.nupkg": {1}, "bad.nupkg": {0}}}
	files.NestedPackages(&doc, func(raw []byte) (model.Document, error) {
		if raw[0] == 0 {
			return model.Document{}, nil
		}
		return model.Document{Components: []model.Component{{ID: "same", Kind: "package", Name: "lib", Version: "1"}}}, nil
	})
	if len(doc.Components) != 3 || len(doc.Edges) != 2 || doc.Components[1].ID == doc.Components[2].ID || !files.Partial {
		t.Fatal(doc)
	}
	for i, path := range []string{"/a.nupkg", "/b.nupkg"} {
		edge := doc.Edges[i]
		if edge.From != "outer" || edge.To != doc.Components[i+1].ID || edge.Kind != "contains" || edge.Evidence.Pointer != path || edge.Evidence.InputDigest != "digest" {
			t.Fatal(edge)
		}
	}
}
