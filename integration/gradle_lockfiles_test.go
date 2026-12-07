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
