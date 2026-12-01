package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/python"
)

func TestInstalledPythonDirectoryReportsUnreadRecords(t *testing.T) {
	root := t.TempDir()
	env := filepath.Join(root, ".venv", "lib", "python3.13", "site-packages")
	for _, name := range []string{"valid-1.0", "broken-9.0", "oversize-1.0", "external-1.0"} {
		if err := os.MkdirAll(filepath.Join(env, name+".dist-info"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	metadata := []byte("Metadata-Version: 2.3\nName: valid\nVersion: 1.0\n")
	if err := os.WriteFile(filepath.Join(env, "valid-1.0.dist-info", "METADATA"), metadata, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env, "broken-9.0.dist-info", "METADATA"), metadata, 0o644); err != nil {
		t.Fatal(err)
	}
	large, err := os.Create(filepath.Join(env, "oversize-1.0.dist-info", "METADATA"))
	if err != nil {
		t.Fatal(err)
	}
	if err := large.Truncate(python.MaxInstalledMetadataBytes + 1); err != nil {
		t.Fatal(err)
	}
	large.Close()
	outside := filepath.Join(t.TempDir(), "METADATA")
	if err := os.WriteFile(outside, []byte("Metadata-Version: 2.3\nName: external-secret\nVersion: 1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(env, "external-1.0.dist-info", "METADATA")); err != nil {
		t.Fatal(err)
	}
	doc, found, err := collectRepositoryPythonInstalled(root, "fixture", true, false)
	if err != nil || !found || len(doc.Components) != 1 || doc.Components[0].Name != "valid" {
		t.Fatalf("invalid metadata changed inventory: found=%v err=%v doc=%#v", found, err, doc)
	}
	unread := 0
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "python_installed_metadata_unscanned" {
			unread++
		}
	}
	if unread != 3 {
		t.Fatalf("unread record issues=%d, want 3", unread)
	}
	if doc.Coverage.GraphState != "partial" || doc.Coverage.OriginState != "partial" {
		t.Fatal("unread metadata reported as complete coverage")
	}
}
