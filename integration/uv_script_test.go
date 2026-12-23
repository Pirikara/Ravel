package integration_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUVScriptLock(t *testing.T) {
	dir := filepath.Join("..", "testdata", "fixtures", "uv-script")
	for _, input := range []string{dir, filepath.Join(dir, "report.py.lock")} {
		doc := scanDevelopmentSample(t, input)
		if len(doc.Components) != 3 || len(doc.Edges) != 3 || len(doc.Origins) != 3 || len(doc.Runtimes) != 1 {
			t.Fatal(input, doc)
		}
		ids := map[string]string{"root": "root"}
		for _, c := range doc.Components {
			if c.PURL != "pkg:pypi/"+c.Name+"@"+c.Version {
				t.Fatal(c)
			}
			ids[c.ID] = c.Name
		}
		want := map[string]string{"root direct report-kit": "", "root direct console": "sys_platform == 'win32'", "report-kit depends_on sheet": ""}
		for _, e := range doc.Edges {
			key := ids[e.From] + " " + e.Kind + " " + ids[e.To]
			if condition, ok := want[key]; !ok || e.Condition != condition {
				t.Fatal(key, e)
			}
			if e.From == "root" && !strings.HasPrefix(e.Evidence.Pointer, "/manifest/requirements/") {
				t.Fatal(e.Evidence)
			}
			delete(want, key)
		}
	}
}

func TestUVScriptIsolation(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "jobs")
	data, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "uv-script", "report.py.lock"))
	if err != nil {
		t.Fatal(err)
	}
	runtimeTestWrite(t, dir, "a.py.lock", string(data))
	runtimeTestWrite(t, dir, "b.pyw.lock", strings.Replace(string(data), ">=3.11", "<3.11", 1))
	runtimeTestWrite(t, dir, "pyproject.toml", "[project]\nname='unrelated'\nversion='1.0'\ndependencies=['other==4.2']\n")
	single := scanDevelopmentSample(t, filepath.Join(dir, "a.py.lock"))
	if len(single.Development) != 0 || len(single.Components) != 3 {
		t.Fatal(single)
	}
	if out, err := exec.Command(executable, "scan", dir, "--manager", "uv").CombinedOutput(); err == nil || !strings.Contains(string(out), "multiple uv") {
		t.Fatal(err, string(out))
	}
	_, merged := diffScan(t, root, "--all", "--recursive")
	// Six script packages plus the independent project and its one package.
	if len(merged.Components) != 8 || len(merged.Edges) != 8 {
		t.Fatal(merged.Coverage)
	}
	files := map[string]string{}
	for _, c := range merged.Components {
		files[c.ID] = filepath.Base(c.Evidence[0].InputPath)
	}
	for _, e := range merged.Edges {
		lock := filepath.Base(e.Evidence.InputPath)
		if files[e.To] != lock || e.From != "root" && files[e.From] != lock {
			t.Fatal("edge crosses independent inputs", e)
		}
	}
	runtimeTestWrite(t, dir, "uv.lock", "version = 1\nrequires-python = '!=3.9.*'\n[[package]]\nname='unrelated'\nversion='1.0'\nsource={virtual='.'}\n")
	_, merged = diffScan(t, dir, "--all")
	if len(merged.Components) != 7 || len(merged.Edges) != 7 {
		t.Fatal(merged.Coverage, len(merged.Components), len(merged.Edges))
	}
	wantScopes := map[string]string{
		filepath.Join(dir, "a.py"):  ">=3.11",
		filepath.Join(dir, "b.pyw"): "<3.11",
		dir:                         "!=3.9.*",
	}
	for _, runtime := range merged.Runtimes {
		if runtime.Name != "python" || wantScopes[runtime.Scope] != runtime.Requirement {
			t.Fatal("unexpected Python requirement", runtime)
		}
		delete(wantScopes, runtime.Scope)
	}
	if len(wantScopes) != 0 {
		t.Fatal("missing Python requirements", wantScopes)
	}
	var projectEdges int
	for _, e := range merged.Edges {
		if e.From == "root" && e.Kind == "project" && filepath.Base(e.Evidence.InputPath) == "uv.lock" {
			projectEdges++
		}
	}
	if projectEdges != 1 {
		t.Fatal(merged.Edges)
	}
}
