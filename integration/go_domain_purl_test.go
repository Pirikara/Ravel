package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestGoDomainOnlyModulePURLs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(file, []byte("module application.example\n\ngo 1.22\n\nrequire dependency.example v1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := exec.Command(executable, "scan", file, "--format", "ravel-json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var doc model.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"application.example": "pkg:golang/application.example", "dependency.example": "pkg:golang/dependency.example@v1.2.3"}
	for _, c := range doc.Components {
		if c.PURL != want[c.Name] {
			t.Fatalf("module identity lost: %#v", c)
		}
		delete(want, c.Name)
	}
	if len(want) != 0 {
		t.Fatal("module components missing", want)
	}
}
