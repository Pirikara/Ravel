package integration_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestAllGradleRetainsProjectAndBuildscriptLockInventories(t *testing.T) {
	project := t.TempDir()
	files := map[string]string{
		"gradle.lockfile":                 "invalid.example:core:1.0=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n",
		"buildscript-gradle.lockfile":     "invalid.example:core:1.0=classpath\nempty=\n",
		"app/gradle.lockfile":             "invalid.example:core:2.0=runtimeClasspath\nempty=\n",
		"app/buildscript-gradle.lockfile": "invalid.example:core:1.0=benchmarkTools\nempty=\n",
	}
	for name, data := range files {
		path := filepath.Join(project, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	result := filepath.Join(t.TempDir(), "gradle.json")
	for _, recursive := range []bool{false, true} {
		args := []string{"--all", "--format", "ravel-json", "--output", result}
		if recursive {
			args = append(args, "--recursive")
		}
		output, code := mavenScan(t, project, args...)
		if code != 0 {
			t.Fatalf("Gradle inventory failed: code=%d output=%s", code, output)
		}
		var doc model.Document
		data, err := os.ReadFile(result)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{
			"gradle.lockfile":             "configurations=compileClasspath,runtimeClasspath",
			"buildscript-gradle.lockfile": "configurations=classpath",
		}
		if recursive {
			want["app/gradle.lockfile"] = "configurations=runtimeClasspath"
			want["app/buildscript-gradle.lockfile"] = "configurations=benchmarkTools"
		}
		if len(doc.Components) != len(want) || len(doc.Coverage.Inputs) != len(want) {
			t.Fatalf("lost independent input occurrences: %#v", doc)
		}
		for _, component := range doc.Components {
			if len(component.Evidence) != 1 {
				t.Fatalf("unexpected evidence: %#v", component)
			}
			relative, err := filepath.Rel(project, component.Evidence[0].InputPath)
			if err != nil {
				t.Fatal(err)
			}
			key := filepath.ToSlash(relative)
			if context, ok := want[key]; !ok || context != component.Context {
				t.Fatalf("wrong per-input configuration: %s: %#v", key, component)
			}
			delete(want, key)
		}
		if len(want) != 0 || len(doc.Edges) != 0 || len(doc.Origins) != 0 {
			t.Fatalf("incomplete inventory or invented graph/origin: %#v", doc)
		}
	}
	// The additional input must receive the same overwrite protection as the
	// primary project lock. Its original content must survive a rejected scan.
	second := filepath.Join(project, "buildscript-gradle.lockfile")
	if output, code := mavenScan(t, project, "--all", "--output", second); code != 2 || !strings.Contains(string(output), "cannot overwrite") {
		t.Fatalf("buildscript input overwrite was not rejected: code=%d output=%s", code, output)
	}
	data, err := os.ReadFile(second)
	if err != nil || string(data) != files["buildscript-gradle.lockfile"] {
		t.Fatalf("buildscript lock changed: %v", err)
	}
}

func TestGradleLegacyMigration(t *testing.T) {
	project := t.TempDir()
	const locks = "gradle/dependency-locks/"
	for name, data := range map[string]string{
		"gradle.lockfile":                              "example:core:2.0=compileClasspath, testCompileClasspath\nempty=annotationProcessor,classpath\n",
		locks + "compileClasspath.lockfile":            "example:obsolete:1\n",
		locks + "testCompileClasspath.lockfile":        "example:obsolete:1\n",
		locks + "annotationProcessor.lockfile":         "example:obsolete:1\n",
		locks + "runtimeClasspath.lockfile":            "# header\r\nexample:core:3.0\r\n",
		locks + "buildscript-classpath.lockfile":       "example:plugin:1\n",
		"child/" + locks + "compileClasspath.lockfile": "example:child:1\n",
		"child/runtimeClasspath.lockfile":              "example:unrelated:1\n",
	} {
		file := filepath.Join(project, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "result.json")
	scan := func(input string, args ...string) model.Document {
		t.Helper()
		output, code := mavenScan(t, input, append(args, "--output", out, "--format", "ravel-json")...)
		if code != 0 {
			t.Fatalf("exit %d: %s", code, output)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var doc model.Document
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	for _, args := range [][]string{nil, {"--manager", "gradle"}, {"--all"}, {"--all", "--recursive"}} {
		doc := scan(project, args...)
		want := map[string]string{
			"gradle.lockfile":                        "example:core:2.0 configurations=compileClasspath,testCompileClasspath",
			locks + "runtimeClasspath.lockfile":      "example:core:3.0 configurations=runtimeClasspath",
			locks + "buildscript-classpath.lockfile": "example:plugin:1 configurations=classpath",
		}
		if len(args) > 1 && args[1] == "--recursive" {
			want["child/"+locks+"compileClasspath.lockfile"] = "example:child:1 configurations=compileClasspath"
		}
		for _, c := range doc.Components {
			if len(c.Evidence) != 1 {
				t.Fatalf("unexpected evidence: %+v", c)
			}
			rel, err := filepath.Rel(project, c.Evidence[0].InputPath)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.ToSlash(rel)
			if want[name] != c.Name+":"+c.Version+" "+c.Context {
				t.Fatalf("%v: unexpected record: %+v", args, c)
			}
			delete(want, name)
		}
		if len(want) > 0 || len(doc.Edges)+len(doc.Origins) > 0 {
			t.Fatalf("%v: missing %v or invented graph/origin", args, want)
		}
	}
	shadowed := filepath.Join(project, locks, "compileClasspath.lockfile")
	if doc := scan(shadowed); len(doc.Components) != 1 || doc.Components[0].Name != "example:obsolete" {
		t.Fatal("explicit file did not retain its own inventory")
	}
	if doc := scan(filepath.Join(project, "child")); len(doc.Components) != 1 || doc.Components[0].Name != "example:child" {
		t.Fatal("legacy-only project not discovered")
	}
	for _, args := range [][]string{nil, {"--all"}} {
		if _, code := mavenScan(t, project, append(args, "--output", shadowed)...); code != 2 {
			t.Fatalf("shadowed file not protected, exit %d", code)
		}
	}
}
