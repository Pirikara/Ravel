package integration_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/gitenv"
	"github.com/Pirikara/Ravel/internal/report"
)

func diffGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Ravel", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.DevNull}, args...)...)
	cmd.Env = append(gitenv.ForDirectory(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func diffCommit(t *testing.T, dir string) string {
	t.Helper()
	diffGit(t, dir, "add", "-A")
	diffGit(t, dir, "commit", "-qm", "test")
	return diffGit(t, dir, "rev-parse", "HEAD")
}

func revisionDiff(t *testing.T, dir, rangeSpec string) report.Diff {
	t.Helper()
	cmd := exec.Command(executable, "diff", rangeSpec, "--network", "deny", "--format", "json")
	cmd.Dir = dir
	cmd.Env = gitenv.ForDirectory()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("diff %v: %s", err, out)
	}
	if strings.Contains(string(out), "ravel-diff-") {
		t.Fatalf("temporary path leaked in diff: %.500s", out)
	}
	var d report.Diff
	if err := json.Unmarshal(out, &d); err != nil || d.Revisions == nil {
		t.Fatalf("invalid JSON diff %v: %.500s", err, out)
	}
	return d
}

func TestGitDiffMergeBaseAndScopes(t *testing.T) {
	dir := t.TempDir()
	diffGit(t, dir, "init", "-q", "-b", "main")
	writeLock := func(v string) {
		runtimeTestWrite(t, dir, "package-lock.json", fmt.Sprintf(`{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"leaf":"%s"}},"node_modules/leaf":{"version":"%s","license":"MIT","resolved":"https://registry.npmjs.org/leaf/-/leaf-%s.tgz"}}}`, v, v, v))
	}
	writeLock("1.0.0")
	base := diffCommit(t, dir)
	runtimeTestWrite(t, dir, "go.mod", "module example.org/baseonly\n\ngo 1.23\n\nrequire example.org/unrelated v1.0.0\n")
	tip := diffCommit(t, dir)
	diffGit(t, dir, "checkout", "-qb", "topic", base)
	runtimeTestWrite(t, dir, "tools/requirements.txt", "leaf==2.0.0\n")
	diffCommit(t, dir)
	add := revisionDiff(t, dir, "HEAD~1...HEAD")
	if len(add.AddedComponents) != 1 || add.AddedComponents[0].Name != "leaf" || len(add.RemovedComponents)+len(add.ChangedComponents)+len(add.RemovedOrigins) != 0 {
		t.Fatalf("adding a nested project changed unrelated packages: %+v", add)
	}
	writeLock("2.0.0")
	runtimeTestWrite(t, dir, ".tool-versions", "pnpm 12.15.0\n")
	head := diffCommit(t, dir)
	writeLock("9.0.0")
	status := diffGit(t, dir, "status", "--porcelain")
	got := revisionDiff(t, filepath.Join(dir, "tools"), "main...HEAD")
	r := got.Revisions
	if r.Base != tip || r.Head != head || r.MergeBase != base || len(got.AddedComponents) != 1 || len(got.RemovedComponents) != 0 || len(got.ChangedComponents) != 1 || len(got.AddedTools) != 1 {
		t.Fatalf("wrong three-dot diff: %+v", got)
	}
	change := got.ChangedComponents[0]
	if change.Before.Version != "1.0.0" || change.After.Version != "2.0.0" || len(got.RemovedEdges) != 0 || len(got.AddedOrigins) == 0 || len(got.RemovedOrigins) != 1 {
		t.Fatalf("wrong lockfile changes: %+v", got)
	}
	cmd := exec.Command(executable, "diff", "main...HEAD")
	cmd.Dir = dir
	cmd.Env = gitenv.ForDirectory()
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "leaf@1.0.0 -> leaf@2.0.0 [package-lock.json]") || strings.Contains(string(out), "unrelated") {
		t.Fatalf("unexpected text diff: %v %s", err, out)
	}
	if diffGit(t, dir, "status", "--porcelain") != status || diffGit(t, dir, "rev-parse", "HEAD") != head {
		t.Fatal("worktree changed")
	}
}

func TestGitDiffEmptyAndInvalidInputs(t *testing.T) {
	dir := t.TempDir()
	diffGit(t, dir, "init", "-q")
	runtimeTestWrite(t, dir, "README.md", "empty\n")
	empty := diffCommit(t, dir)
	runtimeTestWrite(t, dir, "requirements.txt", "sample==2.0.0\n")
	full := diffCommit(t, dir)
	if err := os.Remove(filepath.Join(dir, "requirements.txt")); err != nil {
		t.Fatal(err)
	}
	diffCommit(t, dir)
	add := revisionDiff(t, dir, empty+"..."+full)
	remove := revisionDiff(t, dir, "HEAD~1...HEAD")
	if len(add.AddedComponents) != 1 || len(remove.RemovedComponents) != 1 || len(add.BeforeCoverage.Issues) == 0 || len(remove.AfterCoverage.Issues) == 0 {
		t.Fatalf("expected a first addition and last removal: %+v %+v", add, remove)
	}
	runtimeTestWrite(t, dir, "package-lock.json", "{")
	diffCommit(t, dir)
	for _, target := range []string{"HEAD~1...HEAD", "missing...HEAD"} {
		cmd := exec.Command(executable, "diff", target, "--format", "json")
		cmd.Dir = dir
		cmd.Env = gitenv.ForDirectory()
		if out, err := cmd.Output(); err == nil || len(out) != 0 {
			t.Fatalf("%s: failed input produced a diff: %v %s", target, err, out)
		}
	}
}

func TestGitDiffNpmRegistryChange(t *testing.T) {
	dir := t.TempDir()
	diffGit(t, dir, "init", "-q")
	for _, host := range []string{"registry.npmjs.org", "registry.example.org"} {
		runtimeTestWrite(t, dir, "package-lock.json", fmt.Sprintf(`{"lockfileVersion":3,"packages":{"node_modules/js-tokens":{"version":"1.0.0","resolved":"https://%s/js-tokens/-/js-tokens-1.0.0.tgz"}}}`, host))
		diffCommit(t, dir)
	}
	d := revisionDiff(t, dir, "HEAD~1...HEAD")
	if len(d.RemovedOrigins) != 1 || len(d.AddedOrigins) != 1 || d.AddedOrigins[0].SafeURL != "https://registry.example.org/js-tokens/-/js-tokens-1.0.0.tgz" {
		t.Fatalf("registry change missing: %+v", d)
	}
}
