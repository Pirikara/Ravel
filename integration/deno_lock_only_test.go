package integration_test

import (
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/export"
	"github.com/Pirikara/Ravel/internal/model"
)

func TestDenoLockOnlyCLIInventory(t *testing.T) {
	fixture := filepath.Join("..", "testdata", "fixtures", "deno-lock-only")
	for _, mode := range [][]string{{"--manager", "deno"}, {"--all", "--recursive"}} {
		args := append([]string{"scan", fixture, "--format", "ravel-json"}, mode...)
		data, err := exec.Command(executable, args...).Output()
		if err != nil {
			t.Fatal(err)
		}
		var doc model.Document
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Components) != 4 || len(doc.Edges) != 3 || doc.Coverage.GraphState != "partial" {
			t.Fatalf("standalone lock inventory lost: %#v", doc)
		}
		byID := map[string]string{}
		for _, c := range doc.Components {
			byID[c.ID] = c.Name + "@" + c.Version
			if c.Kind != "package" || c.Context != "reachability=unknown" || c.Evidence[0].Collector != "deno-lock" {
				t.Fatal("locked inventory treated as active use", c)
			}
		}
		want := map[string]bool{
			"@sample/core@1.2.3 -> leaf@4.5.6":        true,
			"@sample/core@2.4.0 -> leaf@4.5.6":        true,
			"@sample/kit@3.0.1 -> @sample/core@1.2.3": true,
		}
		for _, e := range doc.Edges {
			key := byID[e.From] + " -> " + byID[e.To]
			if e.Kind != "depends_on" || !want[key] {
				t.Fatal("invented application edge or incorrect package relation", e)
			}
			delete(want, key)
		}
		if len(want) > 0 {
			t.Fatal("declared dependencies missing", want)
		}
		unknown, remote := 0, 0
		for _, issue := range doc.Coverage.Issues {
			if issue.Code == "lock_package_reachability_unknown" {
				unknown++
			}
			if issue.Code == "lock_remote_reachability_unknown" {
				remote++
			}
		}
		if unknown != 4 || remote != 1 {
			t.Fatal("unestablished reachability was not reported", doc.Coverage.Issues)
		}
		args = append(args, "--strict")
		var exit *exec.ExitError
		if err := exec.Command(executable, args...).Run(); !errors.As(err, &exit) || exit.ExitCode() != 3 {
			t.Fatal("strict scan accepted uncertain reachability", err)
		}
	}
}

func TestDenoLockOnlyExportsKeepInventoryWithoutApplicationEdges(t *testing.T) {
	doc := scanDevelopmentSample(t, filepath.Join("..", "testdata", "fixtures", "deno-lock-only", "deno.lock"))
	cdx, err := export.CycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Properties []struct{ Name, Value string }
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(cdx, &bom); err != nil || len(bom.Components) != 4 {
		t.Fatalf("CycloneDX inventory missing: %v %s", err, cdx)
	}
	for _, component := range bom.Components {
		found := false
		for _, p := range component.Properties {
			found = found || p.Name == "ravel:context" && p.Value == "reachability=unknown"
		}
		if !found {
			t.Fatal("CycloneDX lost reachability annotation", component)
		}
	}
	for _, edge := range bom.Dependencies {
		if edge.Ref == "root" {
			t.Fatal("CycloneDX asserted application dependencies from a lock alone", edge)
		}
	}
	spdx, err := export.SPDX23(doc)
	if err != nil {
		t.Fatal(err)
	}
	var sbom struct {
		Packages      []struct{ SPDXID, Comment string }
		Relationships []struct{ SpdxElementID, RelatedSpdxElement, RelationshipType string }
	}
	if err := json.Unmarshal(spdx, &sbom); err != nil || len(sbom.Packages) != 5 {
		t.Fatalf("SPDX inventory missing: %v %s", err, spdx)
	}
	for _, p := range sbom.Packages {
		if p.SPDXID != "SPDXRef-Root" && !strings.Contains(p.Comment, "reachability=unknown") {
			t.Fatal("SPDX lost reachability annotation", p)
		}
	}
	for _, relation := range sbom.Relationships {
		if relation.RelationshipType == "DEPENDS_ON" && (relation.SpdxElementID == "SPDXRef-Root" || relation.RelatedSpdxElement == "SPDXRef-Root") {
			t.Fatal("SPDX asserted application dependencies from a lock alone", relation)
		}
	}
}
