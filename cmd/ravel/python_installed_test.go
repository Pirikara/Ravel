package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/python"
)

func TestInstalledPythonDirectoryRetainsRecordedDirectURL(t *testing.T) {
	commit := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, data, kind, revision, target string
		symlink                            bool
	}{
		{name: "archive", data: `{"url":"https://archive.example.invalid/example.whl","archive_info":{}}`, kind: "download_url"},
		{name: "vcs", data: `{"url":"https://code.example.invalid/example.git","vcs_info":{"vcs":"git","commit_id":"` + commit + `","requested_revision":"main"},"subdirectory":"src/lib"}`, kind: "vcs", revision: commit, target: "subdirectory=src/lib"},
		{name: "local", data: `{"url":"file:///build-machine/private-path","dir_info":{"editable":true}}`, kind: "local"},
		{name: "local wheel", data: `{"url":"file:///build-machine/private-path/pkg.whl","archive_info":{}}`, kind: "local"},
		{name: "localhost archive", data: `{"url":"file://localhost/tmp/pkg.tar.gz","archive_info":{}}`, kind: "local"},
		{name: "file server", data: `{"url":"file://server/path/pkg.whl","archive_info":{}}`},
		{name: "relative file", data: `{"url":"file:pkg.whl","archive_info":{}}`},
		{name: "missing"},
		{name: "invalid", data: `{"url":`},
		{name: "conflicting variants", data: `{"url":"https://archive.example.invalid/example.whl","archive_info":{},"vcs_info":{"vcs":"git","commit_id":"` + commit + `"}}`},
		{name: "oversized", data: strings.Repeat(" ", common.MaxPythonDirectURLBytes+1)},
		{name: "symlink", data: `{"url":"https://archive.example.invalid/example.whl","archive_info":{}}`, symlink: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dist := filepath.Join(root, ".venv", "lib", "python3.13", "site-packages", "example-1.0.dist-info")
			if err := os.MkdirAll(dist, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dist, "METADATA"), []byte("Metadata-Version: 2.3\nName: example\nVersion: 1.0\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			sidecar := filepath.Join(dist, "direct_url.json")
			if tc.symlink {
				outside := filepath.Join(t.TempDir(), "direct_url.json")
				if err := os.WriteFile(outside, []byte(tc.data), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, sidecar); err != nil {
					t.Fatal(err)
				}
			} else if tc.data != "" {
				if err := os.WriteFile(sidecar, []byte(tc.data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			doc, found, err := collectRepositoryPythonInstalled(root, "fixture", true, false)
			if err != nil || !found || len(doc.Components) != 1 || doc.Components[0].Version != "1.0" {
				t.Fatalf("recorded source changed installed identity: found=%v err=%v doc=%#v", found, err, doc)
			}
			if tc.kind == "" {
				if len(doc.Origins) != 0 {
					t.Fatalf("invalid or missing record supplied an origin: %#v", doc.Origins)
				}
				return
			}
			if len(doc.Origins) != 1 {
				t.Fatalf("expected one recorded origin: %#v", doc.Origins)
			}
			origin := doc.Origins[0]
			if origin.Kind != tc.kind || origin.Status != "recorded_in_install_metadata" || origin.Revision != tc.revision || origin.Target != tc.target || origin.Occurrence != doc.Components[0].ID {
				t.Fatalf("wrong recorded source semantics: %#v", origin)
			}
			canonicalSidecar, err := filepath.EvalSymlinks(sidecar)
			if err != nil {
				t.Fatal(err)
			}
			if origin.Evidence.InputPath != canonicalSidecar || origin.Evidence.Method != "installed-source-record" || origin.Evidence.InputDigest == "" {
				t.Fatalf("sidecar evidence missing: %#v", origin.Evidence)
			}
			if tc.kind == "local" && (origin.SafeURL != "" || origin.LocalPath != "") {
				t.Fatal("build-machine path leaked into current package location")
			}
			for _, issue := range doc.Coverage.Issues {
				if issue.Code == "distribution_source_unavailable" {
					t.Fatal("resolved installation record still reported unavailable")
				}
			}
		})
	}
}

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
