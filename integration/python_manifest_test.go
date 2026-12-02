package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestPythonManifestDeclarations(t *testing.T) {
	fixture := filepath.Join("..", "testdata", "fixtures", "pyproject-declarations")
	for _, args := range [][]string{{fixture}, {fixture, "--all"}, {filepath.Join(fixture, "pyproject.toml")}, {fixture, "--manager", "pyproject"}} {
		argv := append([]string{"scan"}, args...)
		cmd := exec.Command(executable, append(argv, "--format", "ravel-json")...)
		data, err := cmd.Output()
		var doc model.Document
		if err != nil || json.Unmarshal(data, &doc) != nil || len(doc.Components) != 9 || doc.Root == nil || doc.Root.Version != "" {
			t.Fatalf("manifest CLI %v: %v %s", args, err, data)
		}
		if args[0] == fixture && len(doc.Runtimes) != 1 {
			t.Fatal("repository Python requirement missing")
		}
		if doc.Coverage.GraphState != "partial" || len(doc.Edges) != 9 {
			t.Fatalf("unresolved graph asserted complete: %#v", doc.Coverage)
		}
	}
	if output, err := exec.Command(executable, "scan", fixture, "--all", "--strict").CombinedOutput(); err == nil || err.(*exec.ExitError).ExitCode() != 3 {
		t.Fatalf("manifest strict coverage: %v %s", err, output)
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		data, err := exec.Command(executable, "scan", fixture, "--all", "--format", format).Output()
		if err != nil || !strings.Contains(string(data), "example-range") || !strings.Contains(string(data), "v2.0") {
			t.Fatalf("manifest export %s: %v %s", format, err, data)
		}
		var raw any
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatalf("invalid %s JSON: %v", format, err)
		}
		validateMergedSBOMSchema(t, format, raw)
	}
}

func TestPythonManifestDoesNotDuplicateLockInventory(t *testing.T) {
	fixture := filepath.Join("..", "testdata", "fixtures", "pdm-basic")
	data, err := exec.Command(executable, "scan", fixture, "--all", "--format", "ravel-json").Output()
	var doc model.Document
	if err != nil || json.Unmarshal(data, &doc) != nil {
		t.Fatalf("locked project: %v %s", err, data)
	}
	for _, c := range doc.Components {
		for _, e := range c.Evidence {
			if e.Collector == "python-pyproject" {
				t.Fatalf("manifest declarations duplicated the locked population: %#v", c)
			}
		}
	}
}

func TestPythonRequirementsEntrypoints(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"requirements.txt":     "example-core==1.0\n",
		"dev-requirements.txt": "example-tests>=2\n",
		"opt-requirements.txt": "example-extra\n",
		"constraints.txt":      "not-a-dependency==9.9.9\n",
		"notes.txt":            "not-a-dependency==9.9.9\n",
		"pyproject.toml":       "[project]\nname='example-project'\nversion='0.1.0'\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := exec.Command(executable, "scan", dir, "--all", "--format", "ravel-json").Output()
	var doc model.Document
	if err != nil || json.Unmarshal(data, &doc) != nil || len(doc.Components) != 3 || len(doc.Sources) != 4 || doc.Root == nil || doc.Root.Name != "example-project" {
		t.Fatalf("requirements entrypoints: %v %s", err, data)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "dev-requirements.txt"))
	output, err := exec.Command(executable, "scan", dir, "--all", "--output", filepath.Join(dir, "dev-requirements.txt")).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "cannot overwrite") {
		t.Fatalf("requirements input overwritten: %v %s", err, output)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "dev-requirements.txt"))
	if string(before) != string(after) {
		t.Fatal("requirements input changed")
	}
	for _, name := range []string{"requirements.txt", "opt-requirements.txt"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, input := range []string{dir, filepath.Join(dir, "dev-requirements.txt")} {
		if output, err := exec.Command(executable, "scan", input, "--format", "ravel-json").CombinedOutput(); err != nil || !strings.Contains(string(output), "example-tests") {
			t.Fatalf("single requirements entrypoint: %v %s", err, output)
		}
	}
	nested := t.TempDir()
	runtimeTestWrite(t, nested, "service/dev-requirements.txt", "nested-tool==3.0\n")
	if data, err := exec.Command(executable, "scan", nested, "--all", "--recursive", "--format", "ravel-json").CombinedOutput(); err != nil || !strings.Contains(string(data), "nested-tool") {
		t.Fatalf("nested requirements-only project skipped: %v %s", err, data)
	}
}
