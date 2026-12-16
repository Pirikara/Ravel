package gradle

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrationUsesOneUnifiedReadPerContext(t *testing.T) {
	migration := Migration{}
	calls := map[string]int{}
	read := func(file string) ([]byte, error) {
		calls[filepath.ToSlash(file)]++
		if filepath.ToSlash(file) == "app/gradle.lockfile" {
			return []byte("# commented=tools\nexample:core:1=compile, test\nempty=classpath\n"), nil
		}
		return nil, os.ErrNotExist
	}
	for config, want := range map[string]bool{"compile": true, "test": true, "classpath": true, "buildscript-classpath": false, "runtime": false, "tools": false} {
		got, err := migration.Superseded(filepath.Join("app", "gradle", "dependency-locks", config+".lockfile"), read)
		if err != nil || got != want {
			t.Errorf("%s: got %v, %v", config, got, err)
		}
	}
	if len(calls) != 2 || calls["app/gradle.lockfile"] != 1 || calls["app/buildscript-gradle.lockfile"] != 1 {
		t.Fatal(calls)
	}
}

func TestLegacyFormatOnlyAtDefaultLocation(t *testing.T) {
	for _, name := range []string{"other/runtime.lockfile", "gradle/dependency-locks/.lockfile", "gradle/dependency-locks/buildscript-.lockfile", "gradle/dependency-locks/runtime.lockfile.bak", "gradle/dependency-locks/runtime,test.lockfile"} {
		if lock, _ := Legacy(name); lock != "" {
			t.Errorf("unexpected lock %s for %s", lock, name)
		}
	}
	dir := filepath.Join(t.TempDir(), "gradle", "dependency-locks")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "runtime.lockfile")
	for content, valid := range map[string]bool{"# empty configuration\n": true, "group:artifact:1=other\n": false, "group:artifact\n": false, "group:artifact:2\ngroup:artifact:2\n": false} {
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := Collect(file, "project")
		if (err == nil) != valid {
			t.Errorf("unexpected parse result for %q: %v", content, err)
		}
	}
}
