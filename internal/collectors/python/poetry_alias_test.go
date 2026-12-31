package python

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPoetryNormalizedRootAliasEvidenceIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "poetry.lock")
	for file, contents := range map[string]string{
		"poetry.lock":    "[[package]]\nname='shared-name'\nversion='1.2.3'\ngroups=['docs']\n[metadata]\nlock-version='2.1'\n",
		"pyproject.toml": "[tool.poetry.group.docs.dependencies]\nshared_name='>=1.0'\nshared-name='>=1.1'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 32; i++ {
		doc, err := CollectPoetry(lock, "test")
		if err != nil {
			t.Fatal(err)
		}
		if len(doc.Components) != 1 || len(doc.Edges) != 1 {
			t.Fatalf("normalized aliases changed dependency inventory: %#v", doc)
		}
		if !strings.Contains(doc.Edges[0].Condition, "group=docs") || doc.Edges[0].Evidence.Pointer != "/tool/poetry/group/docs/dependencies/shared-name" {
			t.Fatalf("alias selected by map iteration: %#v", doc.Edges[0])
		}
	}
}
