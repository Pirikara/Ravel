package javaarchive

import (
	"archive/zip"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestDeclaredJARRequiresFullUnambiguousLayout(t *testing.T) {
	ref := model.ArchiveReference{Path: "metadata.gz", Kind: "declared", Ecosystem: "maven", Scope: "jar", Name: "example:leaf", Requirement: "2.0"}
	refs := []model.ArchiveReference{ref}
	const name = "data.tar.gz!/lib/example/leaf/2.0/leaf-2.0.jar"
	if got, member, amb := declaredJAR(refs, name); got == nil || *got != (coordinate{"example", "leaf", "2.0"}) || member != ref.Path || amb {
		t.Fatalf("got %v %s %t", got, member, amb)
	}
	for _, path := range []string{"lib/leaf-2.0.jar", "otherexample/leaf/2.0/leaf-2.0.jar", "example/leaf/3.0/leaf-2.0.jar", "example/leaf/2.0/leaf-2.0-sources.jar"} {
		if got, _, amb := declaredJAR(refs, path); got != nil || amb {
			t.Fatal(path)
		}
	}
	other := ref
	other.Name = "lib.example:leaf"
	if got, _, amb := declaredJAR(append(refs, other), name); got != nil || !amb {
		t.Fatal("overlapping Maven suffixes")
	}
}

func TestSharedMetadataBudget(t *testing.T) {
	archive := func(size uint64) *zip.Reader {
		return &zip.Reader{File: []*zip.File{
			{FileHeader: zip.FileHeader{Name: "META-INF/maven/example/leaf/pom.properties", UncompressedSize64: size}},
			{FileHeader: zip.FileHeader{Name: "META-INF/maven/example/leaf/pom.xml", UncompressedSize64: 1}},
			{FileHeader: zip.FileHeader{Name: "example.class", UncompressedSize64: 100}},
		}}
	}
	remaining := metadataBudget(12)
	if !remaining.reserve(archive(5)) || remaining != 6 || remaining.reserve(archive(6)) || remaining != 6 || !remaining.reserve(archive(5)) || remaining != 0 {
		t.Fatal("metadata budget must span JARs and reserve complete sets only")
	}
}
