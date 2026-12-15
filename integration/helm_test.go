package integration_test

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelmChartDependencies(t *testing.T) {
	root := filepath.Join("..", "testdata", "fixtures", "helm-chart")
	for _, input := range []struct {
		path  string
		flags []string
	}{{filepath.Join(root, "Chart.lock"), nil}, {root, []string{"--manager", "helm"}}, {root, []string{"--all", "--recursive"}}} {
		doc, msg, code := runtimeTestScan(t, input.path, input.flags...)
		if code != 0 || len(doc.Components) != 3 || len(doc.Edges) != 3 || len(doc.Origins) != 3 {
			t.Fatalf("%v: %d %s %#v", input, code, msg, doc)
		}
		for _, edge := range doc.Edges {
			if !strings.Contains(edge.Condition, "selection=unresolved") {
				t.Fatalf("lock asserted an active dependency: %+v", edge)
			}
		}
		purls := map[string]bool{}
		for _, c := range doc.Components {
			if c.Name == "pear" && c.Version == "1.2.3" {
				purls[c.PURL] = true
			} else if c.Name != "plum" || c.Version != "" {
				t.Fatalf("unexpected chart identity: %+v", c)
			}
		}
		if len(purls) != 2 || purls[""] {
			t.Fatalf("chart source identity: %v", purls)
		}
	}
	doc, msg, code := runtimeTestScan(t, filepath.Join(root, "Chart.yaml"))
	if code != 0 || doc.Root == nil || doc.Root.Name != "orchard" || doc.Root.Version != "0.4.0" || len(doc.Components) != 3 {
		t.Fatalf("manifest: %d %s %+v", code, msg, doc)
	}
	conditions := map[string]string{}
	for _, e := range doc.Edges {
		conditions[e.To] = e.Condition
	}
	for _, c := range doc.Components {
		switch c.Context {
		case "alias=orchard-east":
			if c.Version != "" || !strings.Contains(conditions[c.ID], "condition=pear.enabled") || !strings.Contains(conditions[c.ID], "tags=fruit") {
				t.Fatalf("alias condition: %+v %q", c, conditions[c.ID])
			}
		case "alias=orchard-west":
			if c.Version != "1.2.3" || conditions[c.ID] != "" {
				t.Fatal(c)
			}
		default:
			if c.Name != "plum" || c.Version != "" || !strings.Contains(conditions[c.ID], "version=1.2") {
				t.Fatal(c)
			}
		}
	}
	foundAlias, foundLocal := false, false
	for _, o := range doc.Origins {
		foundAlias = foundAlias || o.Kind == "registry_identity" && o.Target == "mirror" && o.SafeURL == ""
		foundLocal = foundLocal || o.Kind == "local" && o.LocalPath == "../plum"
	}
	if !foundAlias || !foundLocal {
		t.Fatal(doc.Origins)
	}
}

func TestHelmExportAndInputBoundaries(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "Chart.lock")
	runtimeTestWrite(t, dir, "Chart.lock", "dependencies:\n  - name: pear\n    version: 1.2.3\n    repository: oci://reader:pass123@charts.example/orchard?secret=abcd\n")
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		out, err := exec.Command(executable, "scan", file, "--format", format).Output()
		if err != nil || !json.Valid(out) || !strings.Contains(string(out), "charts.example") || strings.Contains(string(out), "pass123") || strings.Contains(string(out), "secret=") {
			t.Fatalf("%s: %v %s", format, err, out)
		}
		var relationships struct {
			Dependencies  []struct{ DependsOn []string }
			Relationships []struct{ RelationshipType string }
		}
		if err := json.Unmarshal(out, &relationships); err != nil {
			t.Fatal(err)
		}
		for _, d := range relationships.Dependencies {
			if len(d.DependsOn) != 0 {
				t.Fatal("CycloneDX asserted activation", d)
			}
		}
		for _, r := range relationships.Relationships {
			if r.RelationshipType == "DEPENDS_ON" {
				t.Fatal("SPDX asserted activation", r)
			}
		}
	}
	for _, s := range []string{"dependencies: [", "description: wrong input", "dependencies: []\n---\ndependencies: []", "dependencies: [{name: pear, version: banana}]"} {
		runtimeTestWrite(t, dir, "Chart.lock", s)
		if _, _, code := runtimeTestScan(t, file); code == 0 {
			t.Fatalf("accepted %q", s)
		}
	}
	runtimeTestWrite(t, dir, "Chart.lock", "dependencies: []\n")
	doc, msg, code := runtimeTestScan(t, file)
	if code != 0 || len(doc.Components) != 0 {
		t.Fatalf("empty lock: %s %+v", msg, doc)
	}
}
