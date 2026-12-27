package python

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestPythonLockSnapshots(t *testing.T) {
	for _, tc := range []struct {
		file, kind, input string
		collect           func(string, string) (model.Document, error)
	}{
		{"uv.lock", "uv-lock-file", "version = 1\n[[package]]\nname = 'a'\nversion = '1'\n", CollectUV},
		{"poetry.lock", "poetry-lock-file", "package = []\n[metadata]\nlock-version = '2.1'\n", CollectPoetry},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.file)
			if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			doc, err := tc.collect(path, "demo")
			if err != nil {
				t.Fatal(err)
			}
			want := model.InputSnapshot{Kind: tc.kind, Path: path, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(tc.input)))}
			if len(doc.InputSnapshots) != 1 || doc.InputSnapshots[0] != want {
				t.Fatalf("got %v, want %v", doc.InputSnapshots, want)
			}
		})
	}
}

func TestUVSourceKindDisambiguatesSamePath(t *testing.T) {
	input := `version = 1
[[package]]
name = "app"
version = "1"
source = {virtual = "."}
dependencies = [{name = "lib", source = {directory = "lib"}}]
[package.dev-dependencies]
dev = [{name = "lib", source = {editable = "lib"}}]
[[package]]
name = "lib"
version = "1"
source = {directory = "lib"}
[[package]]
name = "lib"
version = "1"
source = {editable = "lib"}
`
	path := filepath.Join(t.TempDir(), "uv.lock")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := CollectUV(path, "demo")
	if err != nil {
		t.Fatal(err)
	}
	pointers := map[string]string{}
	for _, c := range doc.Components {
		pointers[c.ID] = c.Evidence[0].Pointer
	}
	targets := map[string]string{}
	for _, e := range doc.Edges {
		if e.Kind == "direct" {
			targets[e.Condition] = pointers[e.To]
		}
	}
	if len(doc.Edges) != 3 || targets[""] != "/package/1" || targets["group=dev"] != "/package/2" {
		t.Fatalf("unexpected direct dependencies: %v", targets)
	}
}
