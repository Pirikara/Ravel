package pnpm

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordPointersAndDevelopmentScope(t *testing.T) {
	for _, version := range []string{"6.0", "9.0"} {
		t.Run(version, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "pnpm-lock.yaml")
			prefix := ""
			field := "snapshots"
			if version == "6.0" {
				prefix = "/"
				field = "packages"
			}
			lock := "lockfileVersion: '" + version + "'\nimporters:\n  .:\n    devDependencies:\n      '@scope/core':\n        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  '" + prefix + "@scope/core@1.0.0': {}\n"
			if version == "9.0" {
				lock += "snapshots:\n  '@scope/core@1.0.0': {}\n"
			}
			if err := os.WriteFile(file, []byte(lock), 0600); err != nil {
				t.Fatal(err)
			}
			doc, err := Collect(file, "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 1 || len(doc.Edges) != 1 || doc.Edges[0].Condition != "group=dev" {
				t.Fatalf("components=%+v edges=%+v", doc.Components, doc.Edges)
			}
			token := "@scope~1core@1.0.0"
			if version == "6.0" {
				token = "~1" + token
			}
			if got := doc.Components[0].Evidence[0].Pointer; got != "/documents/0/"+field+"/"+token {
				t.Fatal(got)
			}
		})
	}
}

func TestV9EmptyInputSnapshot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pnpm-lock.yaml")
	data := []byte("lockfileVersion: '9.0'\nimporters:\n  .: {}\n")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := Collect(file, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.InputSnapshots) != 1 {
		t.Fatalf("snapshots: %+v", doc.InputSnapshots)
	}
	got := doc.InputSnapshots[0]
	if got.Kind != "pnpm-lock-file" || got.Path != file || got.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(data)) {
		t.Fatalf("snapshot: %+v", got)
	}
}
