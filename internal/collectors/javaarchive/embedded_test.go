package javaarchive

import (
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
