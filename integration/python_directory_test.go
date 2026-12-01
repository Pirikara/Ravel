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

func TestRepositoryInstalledPythonEnvironments(t *testing.T) {
	root := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("requirements.txt", "alpha-pkg>=1\n")
	linux := ".venv/lib/python3.13/site-packages/"
	windows := "other-env/Lib/site-packages/"
	write(linux+"alpha_pkg-1.2.dist-info/METADATA", "Metadata-Version: 2.3\nName: Alpha_Pkg\nVersion: 1.2\nRequires-Dist: beta-pkg>=2\nProject-URL: Source, https://github.com/example/alpha\n")
	write(linux+"beta_pkg-2.4.dist-info/METADATA", "Metadata-Version: 2.3\nName: beta-pkg\nVersion: 2.4\n")
	write(linux+"pip-24.0.dist-info/METADATA", "Metadata-Version: 2.3\nName: pip\nVersion: 24.0\n")
	write(windows+"alpha_pkg-1.2.dist-info/METADATA", "Metadata-Version: 2.3\nName: Alpha_Pkg\nVersion: 1.2\nRequires-Dist: beta-pkg>=2\n")
	write(windows+"beta_pkg-9.0.dist-info/METADATA", "Metadata-Version: 2.3\nName: beta-pkg\nVersion: 9.0\n")
	write(linux+"package_source.py", "raise RuntimeError('source must not execute')\n")
	write(linux+"package/tests/requirements.txt", "uninstalled-fixture==99.0\n")
	out, err := exec.Command(executable, "scan", root, "--all", "--recursive", "--format", "ravel-json").Output()
	if err != nil {
		t.Fatalf("scan installed environments: %v %s", err, out)
	}
	var doc model.Document
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	installed := map[string]model.Component{}
	declared := false
	for _, c := range doc.Components {
		if c.Name == "uninstalled-fixture" {
			t.Fatal("package test manifest promoted to application input")
		}
		for _, e := range c.Evidence {
			if e.Collector == "pip-requirements" && c.Name == "alpha-pkg" && c.Version == "" {
				declared = true
			}
			if e.Collector == "python-dist-info" {
				if c.PURL == "" || c.PURLBasis != "ecosystem_inferred" || e.InputDigest == "" {
					t.Fatalf("installed identity lost: %#v", c)
				}
				installed[c.ID] = c
			}
		}
	}
	if !declared || len(installed) != 5 {
		t.Fatalf("declarations and installed occurrences not preserved: declared=%v installed=%#v", declared, installed)
	}
	links := 0
	for _, e := range doc.Edges {
		a, aOK := installed[e.From]
		b, bOK := installed[e.To]
		if !aOK || !bOK {
			continue
		}
		if a.Name != "Alpha_Pkg" || b.Name != "beta-pkg" || a.Context != b.Context || !strings.Contains(e.Condition, "constraint=(>=2)") {
			t.Fatalf("environment or constraint confused: %#v -> %#v %#v", a, b, e)
		}
		links++
	}
	if links != 2 {
		t.Fatalf("installed dependency links = %d, want 2", links)
	}
	if len(doc.Development) == 0 {
		t.Fatal("installed source repository metadata lost")
	}
}

func TestRepositoryPythonSitePackagesRootAndLegacyMetadata(t *testing.T) {
	root := filepath.Join(t.TempDir(), "dist-packages")
	legacy := filepath.Join(root, "legacy.egg-info")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"legacy.egg-info/PKG-INFO":     "Metadata-Version: 1.2\nName: legacy\nVersion: 1.0\n",
		"legacy.egg-info/requires.txt": "helper==2.0\n",
		"helper-2.0.egg-info":          "Metadata-Version: 1.2\nName: helper\nVersion: 2.0\n",
	} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(executable, "scan", root, "--all", "--format", "ravel-json").Output()
	if err != nil {
		t.Fatalf("scan site-packages root: %v %s", err, out)
	}
	var doc model.Document
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("legacy records missing: %#v", doc.Components)
	}
	links := 0
	for _, edge := range doc.Edges {
		if edge.Kind == "depends_on" {
			links++
		}
	}
	if links != 1 {
		t.Fatalf("legacy requires.txt links = %d, want 1", links)
	}
	fromWorkingDirectory := exec.Command(executable, "scan", ".", "--all", "--format", "ravel-json")
	fromWorkingDirectory.Dir = root
	if output, err := fromWorkingDirectory.Output(); err != nil {
		t.Fatalf("scan current site-packages directory: %v %s", err, output)
	}
	metadata := filepath.Join(legacy, "PKG-INFO")
	before, err := os.ReadFile(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(executable, "scan", root, "--all", "--output", metadata).CombinedOutput(); err == nil || !strings.Contains(string(output), "cannot overwrite installed metadata") {
		t.Fatalf("installed metadata overwrite accepted: %v %s", err, output)
	}
	after, err := os.ReadFile(metadata)
	if err != nil || string(before) != string(after) {
		t.Fatal("installed metadata modified")
	}
}
