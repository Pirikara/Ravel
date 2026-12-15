package python

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyPoetryFileTable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "poetry.lock")
	for _, example := range []struct {
		version, other string
		hashes         int
	}{
		{"1.0", "", 1}, {"1.1", "", 1}, {"1.0", "[[package]]\nname='DEMO'\nversion='1.1.0'\n", 0}, {"2.1", "", 0},
	} {
		text := "[[package]]\nname='demo'\nversion='1.0.0'\n" + example.other + "[metadata]\nlock-version='" + example.version + "'\n[metadata.files]\ndemo=[{file='demo.tar.gz',hash='sha256:" + strings.Repeat("a", 64) + "'}]\n"
		if err := os.WriteFile(file, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
		doc, err := CollectPoetry(file, "demo-project")
		if err != nil || len(doc.Components) == 0 {
			t.Fatal(err)
		}
		for _, p := range doc.Components {
			if len(p.Hashes) != example.hashes {
				t.Fatal(example, p.Hashes)
			}
		}
	}
}

func TestZippedEggIdentity(t *testing.T) {
	file := filepath.Join(t.TempDir(), "renamed.egg")
	for _, example := range []struct {
		path, extra string
		copies      int
		valid       bool
	}{
		{"EGG-INFO/PKG-INFO", "", 1, true},
		{"EGG-INFO/PKG-INFO", "Name: second\n", 1, false},
		{"nested/EGG-INFO/PKG-INFO", "", 1, false},
		{"EGG-INFO/PKG-INFO", "", 2, false},
	} {
		output, err := os.Create(file)
		if err != nil {
			t.Fatal(err)
		}
		w := zip.NewWriter(output)
		for i := 0; i < example.copies; i++ {
			e, err := w.Create(example.path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = e.Write([]byte("Metadata-Version: 1.2\nName: Demo_Example\nVersion: 1.2.3\n" + example.extra + "\n")); err != nil {
				t.Fatal(err)
			}
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		if err = output.Close(); err != nil {
			t.Fatal(err)
		}
		doc, err := CollectEgg(file, "test")
		if err != nil || len(doc.Components) != 1 {
			t.Fatal(err)
		}
		c := doc.Components[0]
		if (c.Kind == "package") != example.valid {
			t.Fatal(example, c)
		}
		if example.valid && (c.Version != "1.2.3" || c.PURL != "pkg:generic/pypi/demo-example@1.2.3" || c.Evidence[0].Pointer != "/EGG-INFO/PKG-INFO" || len(c.Hashes) != 1 || len(doc.Edges) != 0) {
			t.Fatal(c)
		}
	}
}

func TestLegacyPoetryDevelopmentConditions(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "poetry.lock")
	if err := os.WriteFile(file, []byte(`[[package]]
name = "helper"
version = "1.0"
category = "dev"
marker = "sys_platform == 'linux'"
[package.dependencies]
leaf = "2.0"
[[package]]
name = "leaf"
version = "2.0"
category = "main"
[metadata]
lock-version = "1.0"
`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[tool.poetry.dev-dependencies]\nhelper='1.0'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	doc, err := CollectPoetry(file, "demo")
	if err != nil || len(doc.Edges) != 2 {
		t.Fatal(err, doc.Edges)
	}
	for _, edge := range doc.Edges {
		if edge.Condition != "group=dev && sys_platform == 'linux'" || edge.From == "root" && edge.Evidence.Pointer != "/tool/poetry/dev-dependencies/helper" {
			t.Fatal(edge)
		}
	}
}

func TestLegacyPoetryAliasKeepsDeclarationPointer(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "poetry.lock")
	if err := os.WriteFile(lock, []byte("[[package]]\nname='helper'\nversion='1.0'\n[metadata]\nlock-version='1.0'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	manifest := "[dependency-groups]\ndev=['Helper==1.0']\n[tool.poetry.dev-dependencies]\nhelper='==1.0'\n"
	if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}
	doc, err := CollectPoetry(lock, "demo")
	if err != nil || len(doc.Edges) != 1 || doc.Edges[0].Evidence.Pointer != "/dependency-groups/dev/0" {
		t.Fatal(err, doc.Edges)
	}
}
