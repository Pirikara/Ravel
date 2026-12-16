package oci

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestGradleImageMigration(t *testing.T) {
	const root = "app/gradle/dependency-locks/"
	files := map[string]imageProjectFile{
		"app/gradle.lockfile":                  {data: []byte("example:core:1=compileClasspath\nempty=old\n")},
		root + "runtimeClasspath.lockfile":     {data: []byte("example:core:1\nexample:other:1\n")},
		root + "old.lockfile":                  {data: []byte("example:core:1\n")},
		"elsewhere/" + root + "extra.lockfile": {data: []byte("example:core:1\n")},
	}
	if !isImageProjectFile(root+"old.lockfile") || isImageProjectFile("app/old.lockfile") {
		t.Fatal("wrong legacy file discovery")
	}
	doc := model.Document{Components: []model.Component{{
		ID: "jar", Name: "example:core", Version: "1", Kind: "package", PURL: "pkg:maven/example/core@1",
		Evidence: []model.Evidence{{Collector: "java-archive", InputPath: "oci:layer!/app/lib/core.jar"}},
	}}}
	if err := correlateImageLocks(&doc, files); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || len(doc.Edges) != 0 || len(doc.Origins) != 0 {
		t.Fatal("invented installed package or relationship")
	}
	want := map[string]bool{"app/gradle.lockfile": true, root + "runtimeClasspath.lockfile": true}
	for _, e := range doc.Components[0].Evidence[1:] {
		_, path, _ := strings.Cut(e.InputPath, "!/")
		if !want[path] {
			t.Fatalf("unexpected lock evidence: %+v", e)
		}
		if e.InputDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(files[path].data)) {
			t.Fatalf("wrong lock digest for %s: %s", path, e.InputDigest)
		}
		delete(want, path)
	}
	if len(want) > 0 {
		t.Fatalf("missing evidence: %v, issues: %+v", want, doc.Coverage.Issues)
	}
}
