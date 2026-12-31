package python

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func poetryScopeDocument(t *testing.T, manifest string) model.Document {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{
		"pyproject.toml": manifest,
		"poetry.lock": "[[package]]\nname='benchmark-core'\nversion='1.2.3'\noptional=true\ngroups=['main']\n" +
			"[[package]]\nname='benchmark-leaf'\nversion='4.5.6'\ngroups=['main']\n" +
			"[metadata]\nlock-version='2.1'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := CollectPoetry(filepath.Join(dir, "poetry.lock"), "test")
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestPoetryClassicExtrasRetainEachNamedRootScope(t *testing.T) {
	doc := poetryScopeDocument(t, "[tool.poetry.dependencies]\nbenchmark_core={version='==1.2.3',optional=true}\n"+
		"[tool.poetry.extras]\nFeature_One=['benchmark-core']\nfeature-two=['benchmark_core']\n")
	if len(doc.Edges) != 2 {
		t.Fatalf("lost extra roots or invented an unconditional root: %#v", doc.Edges)
	}
	want := map[string]bool{"feature-one": false, "feature-two": false}
	for _, edge := range doc.Edges {
		if edge.From != "root" || edge.Kind != "direct" || !strings.Contains(edge.Condition, "optional") {
			t.Fatalf("invalid potential extra root: %#v", edge)
		}
		for name := range want {
			if strings.Contains(edge.Condition, "extra="+name) {
				want[name] = true
			}
		}
	}
	for name, found := range want {
		if !found {
			t.Fatalf("missing named extra %s: %#v", name, doc.Edges)
		}
	}
}

func TestPoetryPEP735GroupsExpandIncludesWithTheSelectedGroupScope(t *testing.T) {
	doc := poetryScopeDocument(t, "[dependency-groups]\nQA_Tools=['benchmark-core==1.2.3']\n"+
		"dev=[{include-group='qa-tools'},'benchmark-leaf==4.5.6']\n")
	if len(doc.Edges) != 3 {
		t.Fatalf("incomplete expanded group declarations: %#v", doc.Edges)
	}
	counts := map[string]int{}
	for _, edge := range doc.Edges {
		if edge.From != "root" || edge.Kind != "direct" {
			t.Fatalf("group membership became a package edge: %#v", edge)
		}
		if !strings.HasPrefix(edge.Evidence.Pointer, "/dependency-groups/") {
			t.Fatalf("group declaration lost its actual source pointer: %#v", edge.Evidence)
		}
		for _, group := range []string{"dev", "qa-tools"} {
			if strings.Contains(edge.Condition, "group="+group) {
				counts[group]++
			}
		}
	}
	if counts["dev"] != 2 || counts["qa-tools"] != 1 {
		t.Fatalf("incorrect included group scopes: %#v", counts)
	}
}

func TestPoetryClassicGroupsExpandNestedIncludes(t *testing.T) {
	doc := poetryScopeDocument(t, "[tool.poetry.group.lint.dependencies]\nbenchmark-core='==1.2.3'\n"+
		"[tool.poetry.group.unit]\ninclude-groups=['lint']\n"+
		"[tool.poetry.group.check]\ninclude-groups=['unit']\n"+
		"[tool.poetry.group.test.dependencies]\nbenchmark-leaf='==4.5.6'\n")
	counts := map[string]int{}
	for _, edge := range doc.Edges {
		if !strings.HasPrefix(edge.Evidence.Pointer, "/tool/poetry/group/") {
			t.Fatalf("group declaration lost its actual source pointer: %#v", edge.Evidence)
		}
		counts[strings.Split(edge.Condition, " && ")[0]]++
	}
	for _, group := range []string{"check", "unit", "lint", "test"} {
		if counts["group="+group] != 1 {
			t.Fatalf("wrong expanded group scopes: %#v", counts)
		}
	}
}

func TestPoetryRootGitVariantsSelectTheirOwnLockedRecord(t *testing.T) {
	dir := t.TempDir()
	const source = "https://code.example.invalid/core.git"
	lock := "[metadata]\nlock-version='2.1'\n"
	for i, branch := range []string{"stable", "next", "unrequested"} {
		lock += "[[package]]\nname='benchmark-core'\nversion='1.2.3'\ngroups=['main']\n" +
			"[package.source]\ntype='git'\nurl='" + source + "'\nreference='" + branch +
			"'\nresolved_reference='" + strings.Repeat(string(rune('a'+i)), 40) + "'\n"
	}
	manifest := "[tool.poetry.dependencies]\nbenchmark-core=[" +
		"{git='" + source + "',branch='stable'}," +
		"{git='" + source + "',branch='next'}]\n"
	for name, data := range map[string]string{"pyproject.toml": manifest, "poetry.lock": lock} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := CollectPoetry(filepath.Join(dir, "poetry.lock"), "test")
	if err != nil {
		t.Fatal(err)
	}
	revisions := map[string]string{}
	for _, origin := range doc.Origins {
		revisions[origin.Occurrence] = origin.Revision
	}
	if len(doc.Edges) != 2 {
		t.Fatalf("expected two root Git variants: %#v", doc.Edges)
	}
	for _, edge := range doc.Edges {
		if rev := revisions[edge.To]; edge.From != "root" || edge.Kind != "direct" ||
			(rev != strings.Repeat("a", 40) && rev != strings.Repeat("b", 40)) {
			t.Fatalf("unexpected Git dependency edge: %#v", edge)
		}
	}
}

func TestPoetryGitURLsMatchNativeLockSerialization(t *testing.T) {
	const scp = "git@code.example.invalid:team/core.git"
	const ssh = "ssh://git@code.example.invalid/team/core.git"
	for _, tc := range []struct {
		name, declared, recorded, lockVersion, subdirectory string
		want                                                int
	}{
		{"normalized-scp", scp, ssh, "2.1", "", 1},
		{"legacy-scp", scp, scp, "1.1", "", 1},
		{"git-prefix", "git+https://code.example.invalid/team/core.git", "https://code.example.invalid/team/core.git", "2.1", "", 1},
		{"different-user", scp, "ssh://deploy@code.example.invalid/team/core.git", "2.1", "", 0},
		{"different-port", scp, "ssh://git@code.example.invalid:2222/team/core.git", "2.1", "", 0},
		{"different-host", scp, "ssh://git@other.example.invalid/team/core.git", "2.1", "", 0},
		{"different-path", scp, "ssh://git@code.example.invalid/team/other.git", "2.1", "", 0},
		{"different-subdirectory", scp, ssh, "2.1", "subproject", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := "[tool.poetry.dependencies]\nbenchmark-core={git='" + tc.declared + "',branch='main'}\n"
			lock := "[[package]]\nname='benchmark-core'\nversion='1.2.3'\n" +
				"[package.source]\ntype='git'\nurl='" + tc.recorded + "'\nreference='main'\nsubdirectory='" + tc.subdirectory + "'\n" +
				"[metadata]\nlock-version='" + tc.lockVersion + "'\n"
			for name, data := range map[string]string{"pyproject.toml": manifest, "poetry.lock": lock} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			doc, err := CollectPoetry(filepath.Join(dir, "poetry.lock"), "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 1 || len(doc.Edges) != tc.want ||
				tc.want == 1 && (doc.Edges[0].From != "root" || doc.Edges[0].To != doc.Components[0].ID) {
				t.Fatalf("expected %d edges between the project and its Git dependency: %#v", tc.want, doc.Edges)
			}
		})
	}
}

func TestPoetryInvalidGroupIncludesStayPartialWithoutInventedRoots(t *testing.T) {
	for _, groups := range []string{
		"a=[{include-group='b'}]\nb=[{include-group='a'}]",
		"a=[{include-group='missing'}]",
		"QA_Tools=['benchmark-core==1.2.3']\nqa-tools=['benchmark-leaf==4.5.6']",
	} {
		doc := poetryScopeDocument(t, "[dependency-groups]\n"+groups+"\n")
		if len(doc.Edges) != 0 || doc.Coverage.GraphState == "complete_for_scope" {
			t.Fatalf("unresolved groups were presented as selected roots: %#v", doc)
		}
		found := false
		for _, issue := range doc.Coverage.Issues {
			found = found || strings.HasPrefix(issue.Code, "python_manifest_group_")
		}
		if !found {
			t.Fatalf("missing unresolved group diagnosis: %#v", doc.Coverage)
		}
	}
}
