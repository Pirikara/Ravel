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

func gitPathEnvironment(values map[string]string) []string {
	var env []string
	for _, v := range os.Environ() {
		key, _, _ := strings.Cut(v, "=")
		if _, replace := values[key]; !replace {
			env = append(env, v)
		}
	}
	for key, value := range values {
		env = append(env, key+"="+value)
	}
	return env
}

func TestGitProvenanceWithCaseAliasPWD(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("Git is unavailable")
	}
	parent := t.TempDir()
	repository := filepath.Join(parent, "MixedCaseCheckout")
	if err := os.Mkdir(repository, 0755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "mixedcasecheckout")
	canonicalInfo, _ := os.Stat(repository)
	aliasInfo, err := os.Stat(alias)
	if err != nil || !os.SameFile(canonicalInfo, aliasInfo) {
		t.Skip("filesystem distinguishes path letter case")
	}
	data, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "npm-v3", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repository, "package-lock.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repository}, args...)...)
		cmd.Env = gitPathEnvironment(map[string]string{"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"})
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet")
	git("add", "package-lock.json")
	git("-c", "user.name=Ravel Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture")
	commit := git("rev-parse", "HEAD")
	for _, pwd := range []string{repository, alias} {
		for _, input := range []string{".", "package-lock.json"} {
			t.Run(filepath.Base(pwd)+"/"+input, func(t *testing.T) {
				output := filepath.Join(t.TempDir(), "scan.json")
				cmd := exec.Command(executable, "scan", input, "--strict", "--format", "ravel-json", "--output", output)
				cmd.Dir = repository
				cmd.Env = gitPathEnvironment(map[string]string{"PWD": pwd, "SOURCE_DATE_EPOCH": "1700000000", "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1"})
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("strict scan with PWD=%s: %v %s", pwd, err, out)
				}
				data, err := os.ReadFile(output)
				if err != nil {
					t.Fatal(err)
				}
				var doc model.Document
				if err := json.Unmarshal(data, &doc); err != nil {
					t.Fatal(err)
				}
				if len(doc.Git) != 1 || doc.Git[0].Commit != commit || doc.Git[0].Dirty || doc.Git[0].Scope != input || len(doc.Coverage.Issues) != 0 {
					t.Fatalf("provenance/coverage: %+v %+v", doc.Git, doc.Coverage)
				}
			})
		}
	}
}
