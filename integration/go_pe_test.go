package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestRepositoryWindowsGoExecutables(t *testing.T) {
	for _, arch := range []string{"amd64", "386"} {
		t.Run(arch, func(t *testing.T) {
			data, goVersion, moduleVersion := goBinaryFixture(t, "windows", arch)
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "tool.EXE"), data, 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(executable, "scan", root, "--all", "--recursive", "--include-binaries", "--format", "ravel-json").Output()
			if err != nil {
				t.Fatalf("scan PE executable without Unix executable bit: %v %s", err, out)
			}
			var doc model.Document
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatal(err)
			}
			foundModule, foundRuntime := false, false
			for _, c := range doc.Components {
				if c.Name == "golang.org/x/mod" && c.Version == moduleVersion && c.PURL == "pkg:golang/golang.org/x/mod@"+moduleVersion {
					foundModule = true
				}
				if c.Name == "stdlib" && c.Version == goVersion {
					foundRuntime = true
				}
			}
			if !foundModule || !foundRuntime {
				t.Fatalf("PE module or toolchain missing: %#v", doc)
			}
		})
	}
}
