package python

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPoetryNumericConstraints(t *testing.T) {
	for _, tc := range []struct {
		spec, version   string
		match, verified bool
	}{
		{">=1,<2", "1.10.2", true, true},
		{">=1, <2", "2.0.0", false, true},
		{">= 1.02, <=1.10", "1.10.0", true, true},
		{">1.9,!=1.10", "1.10.0", false, true},
		{">1.9,!=1.11", "1.10.0", true, true},
		{"==1.0", "0!1", true, true},
		{"===1.0", "1.0.0", false, true},
		{">=1!1.0", "9999999999999999999999.2", false, true},
		{"~=1.4", "1.8", true, true},
		{"~=1.4.0", "1.5", false, true},
		{"~1.4", "1.5", false, true},
		{"^0.4.1", "0.4.5", true, true},
		{"^0.4.1", "0.5", false, true},
		{"^0.0.2", "0.0.3", false, true},
		{"^0.0.0.1", "0.0.0", false, true},
		{"^0.0.0.1", "0.0.0.1", true, true},
		{"^0.0.0.1", "0.0.0.2", true, true},
		{"^0.0.0.1", "0.0.1", false, true},
		{"^1.3", "2", false, true},
		{">=1,<2", "1.2rc1", false, false},
		{"==1.2rc1", "1.2rc1", true, true},
		{"~=1", "1.2", false, false},
		{">2 || <1", "0.9", false, false},
	} {
		if m, v := poetryConstraintMatch(tc.spec, tc.version); m != tc.match || v != tc.verified {
			t.Errorf("constraint %q on %q returned (%t, %t), want (%t, %t)", tc.spec, tc.version, m, v, tc.match, tc.verified)
		}
	}
}

func TestPoetryRangeTargets(t *testing.T) {
	dir := t.TempDir()
	lock := `[[package]]
name = "core"
version = "1.0.0"
[package.dependencies]
leaf = [
    {version = ">=1,<2", markers = "python_version < '3.12'"},
    {version = ">=2,<3", markers = "python_version >= '3.12'"},
]
stale = ">=2,<3"
[[package]]
name = "leaf"
version = "2.0.0"
markers = "python_version >= '3.12'"
[[package]]
name = "leaf"
version = "1.0.0"
markers = "python_version < '3.12'"
[[package]]
name = "stale"
version = "1.0.0"
[metadata]
lock-version = "2.1"
`
	manifest := `[project]
dependencies = ["core>=1,<2", "leaf>=2,<3; python_version >= '3.12'", "stale>=2"]
`
	for name, data := range map[string]string{"poetry.lock": lock, "pyproject.toml": manifest} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := CollectPoetry(filepath.Join(dir, "poetry.lock"), "test")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{"root": "root"}
	for _, c := range doc.Components {
		names[c.ID] = c.Name + "@" + c.Version
	}
	want := map[string]string{
		"root/core@1.0.0":       "",
		"root/leaf@2.0.0":       "python_version >= '3.12'",
		"core@1.0.0/leaf@1.0.0": "python_version < '3.12'",
		"core@1.0.0/leaf@2.0.0": "python_version >= '3.12'",
	}
	for _, edge := range doc.Edges {
		key := names[edge.From] + "/" + names[edge.To]
		if condition, ok := want[key]; !ok || condition != edge.Condition {
			t.Fatalf("unexpected %s with condition %q", key, edge.Condition)
		}
		delete(want, key)
	}
	if len(want) != 0 || len(doc.Components) != 4 {
		t.Fatalf("missing edges %v or lost lock records: %#v", want, doc.Components)
	}
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "unresolved_dependency" && issue.Name == "stale" {
			return
		}
	}
	t.Fatalf("missing unresolved diagnostic: %#v", doc.Coverage.Issues)
}
