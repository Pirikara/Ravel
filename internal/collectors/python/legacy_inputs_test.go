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
