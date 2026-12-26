package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestGitWorktreeScope(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "Repository")
	nested := filepath.Join(root, "pkg", "deeper")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(nested, "package.json")
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, want string }{{root, "."}, {nested, filepath.Join("pkg", "deeper")}, {file, filepath.Join("pkg", "deeper", "package.json")}} {
		got, err := gitWorktreeScope(root, tc.input)
		if err != nil || got != tc.want {
			t.Fatalf("%q: %q %v", tc.input, got, err)
		}
	}
	out := filepath.Join(parent, "Repository-other")
	if err := os.Mkdir(out, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := gitWorktreeScope(root, out); err == nil {
		t.Fatal("accepted a sibling with a shared path prefix")
	}
	// Test the actual filesystem's case semantics instead of assuming an OS.
	alias := filepath.Join(parent, "repository")
	rootInfo, _ := os.Stat(root)
	aliasInfo, aliasErr := os.Stat(alias)
	if aliasErr == nil && os.SameFile(rootInfo, aliasInfo) {
		for _, tc := range []struct{ input, want string }{{alias, "."}, {filepath.Join(alias, "pkg", "deeper"), filepath.Join("pkg", "deeper")}, {filepath.Join(alias, "pkg", "deeper", "package.json"), filepath.Join("pkg", "deeper", "package.json")}} {
			got, err := gitWorktreeScope(root, tc.input)
			if err != nil || got != tc.want {
				t.Fatalf("case alias: %q %q %v", tc.input, got, err)
			}
		}
	} else {
		if err := os.Mkdir(alias, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := gitWorktreeScope(root, alias); err == nil {
			t.Fatal("conflated distinct case-sensitive directories")
		}
	}
}

func TestGitWorktreeScopeDirectoryAliases(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "worktree")
	nested := filepath.Join(root, "nested")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(nested, "go.mod")
	if err := os.WriteFile(file, []byte("module example.test/app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "directory-alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Skipf("directory aliases unavailable: %v", err)
	}
	for _, tc := range []struct{ root, input, want string }{
		{alias, root, "."}, {alias, nested, "nested"}, {alias, file, filepath.Join("nested", "go.mod")},
		{root, filepath.Join(alias, "nested", "go.mod"), filepath.Join("nested", "go.mod")},
	} {
		got, err := gitWorktreeScope(tc.root, tc.input)
		if err != nil || got != tc.want {
			t.Fatalf("directory alias: %q %v", got, err)
		}
	}
}

func TestLocalGitCaseAlias(t *testing.T) {
	repository, commit := testGitRepository(t)
	parent := filepath.Dir(repository)
	canonical := filepath.Join(parent, "MixedCaseCheckout")
	if err := os.Rename(repository, canonical); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "mixedcasecheckout")
	a, err := os.Stat(canonical)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(alias)
	if err != nil || !os.SameFile(a, b) {
		t.Skip("filesystem uses distinct paths for letter case")
	}
	for _, tc := range []struct{ input, scope string }{{alias, "."}, {filepath.Join(alias, "go.mod"), "go.mod"}} {
		got, err := localGitProvenance(tc.input)
		if err != nil || got == nil || got.Commit != commit || got.Dirty || got.Scope != tc.scope {
			t.Fatalf("case alias provenance: %+v %v", got, err)
		}
	}
}

func TestRemoteToolDeclarationScope(t *testing.T) {
	doc := model.Document{Tools: []model.VersionRequirement{{Scope: "/checkout/app", Evidence: model.Evidence{InputPath: "/checkout/app/.tool-versions"}}}}
	rewriteGitPaths(&doc, "/checkout", "repo")
	if doc.Tools[0].Scope != "repo/app" || doc.Tools[0].Evidence.InputPath != "repo/app/.tool-versions" {
		t.Fatalf("%+v", doc.Tools)
	}
}

func TestRemoteSnapshotPaths(t *testing.T) {
	doc := model.Document{InputSnapshots: []model.InputSnapshot{{Path: "/checkout/app/status", Digest: "unchanged"}}}
	rewriteGitPaths(&doc, "/checkout", "repo")
	if doc.InputSnapshots[0].Path != "repo/app/status" || doc.InputSnapshots[0].Digest != "unchanged" {
		t.Fatalf("%+v", doc.InputSnapshots)
	}
}
