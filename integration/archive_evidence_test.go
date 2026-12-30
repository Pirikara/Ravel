package integration_test

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestArchivePayloadAndReferences(t *testing.T) {
	const stem = "example_core-1.2.0rc1"
	const base = stem + "/lib/_vendor/"
	root := t.TempDir()
	file := writeSdist(t, root, stem+".tar.gz",
		sdistMember{stem + "/PKG-INFO", strings.Replace(sdistInfo, "external-only", "external-only==2.0.3", 1)},
		sdistMember{base + "actual-1.0.dist-info/RECORD", "actual/__init__.py,,\n"},
		sdistMember{base + "actual/__init__.py", "pass\n"},
		sdistMember{base + "actual-1.0.dist-info/METADATA", "Metadata-Version: 2.2\nName: actual\nVersion: 1.0\n\n"},
		sdistMember{base + "ghost-1.0.dist-info/METADATA", "Metadata-Version: 2.2\nName: ghost\nVersion: 1.0\n\n"},
		sdistMember{base + "ghost-1.0.dist-info/RECORD", "ghost/missing.py,,\n"},
		sdistMember{stem + "/Cargo.toml", "[dependencies]\nrenamed = {package='actual', version='1'}\n"},
		sdistMember{stem + "/Cargo.lock", "version=4\n[[package]]\nname='actual'\nversion='1.0'\n"})
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		data, err := exec.Command(executable, "scan", file, "--format", format).Output()
		if err != nil {
			t.Fatal(err)
		}
		if format == "ravel-json" {
			var doc model.Document
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 2 || len(doc.Edges) != 1 || doc.Edges[0].Kind != "contains" || !hasArchiveIssue(doc, "archive_inventory_partial") {
				t.Fatal(string(data))
			}
			for _, c := range doc.Components {
				if c.ID == doc.Edges[0].From {
					if c.Name != "Example.Core" || len(c.ArchiveReferences) != 3 || c.ArchiveReferences[0].Kind != "locked" || c.ArchiveReferences[1].Name != "actual" || c.ArchiveReferences[2].Requirement != "==2.0.3" {
						t.Fatal(c)
					}
				} else if c.ID != doc.Edges[0].To || c.Name != "actual" || len(c.Hashes) != 0 || len(c.Evidence) != 2 || !strings.HasSuffix(c.Evidence[1].Pointer, "actual/__init__.py") {
					t.Fatal(c)
				}
			}
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(data, &body); err != nil {
			t.Fatal(err)
		}
		validateMergedSBOMSchema(t, format, body)
		if !strings.Contains(string(data), "ravel:archiveReference") || !strings.Contains(string(data), "Cargo.lock") {
			t.Fatal(string(data))
		}
		if format == "cyclonedx-json" {
			top := body["components"].([]any)
			if len(top) != 1 || top[0].(map[string]any)["components"].([]any)[0].(map[string]any)["name"] != "actual" || strings.Contains(string(data), `"dependsOn": [`) {
				t.Fatal(string(data))
			}
		} else if !strings.Contains(string(data), `"CONTAINS"`) || strings.Contains(string(data), `"DEPENDS_ON"`) {
			t.Fatal(string(data))
		}
	}
}

func TestArchiveDiscoveryWithNestedNpmBundles(t *testing.T) {
	root := t.TempDir()
	writeSdist(t, root, "bundle.tgz",
		sdistMember{"package/package.json", `{"name":"outer","version":"1.0.0"}`},
		sdistMember{"package/node_modules/@a/lib/package.json", `{"name":"@a/lib","version":"2.0.0"}`},
		sdistMember{"package/node_modules/@a/lib/index.js", "module.exports = 2"},
		sdistMember{"package/node_modules/@a/lib/node_modules/inner/index.js", "module.exports = 1"},
		sdistMember{"package/node_modules/@a/lib/node_modules/inner/package.json", `{"name":"inner","version":"3.0.0"}`},
		sdistMember{"package/node_modules/empty/package.json", `{"name":"empty","version":"4.0.0"}`},
		sdistMember{"package/node_modules/empty/package-lock.json", `{"lockfileVersion":3,"packages":{}}`},
		sdistMember{"package/npm-shrinkwrap.json", `{"lockfileVersion":3,"packages":{"node_modules/other":{"version":"5.0.0"}}}`})
	data, err := exec.Command(executable, "scan", root, "--all", "--recursive", "--include-archives", "--format", "ravel-json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var doc model.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if hasArchiveIssue(doc, "archive_inventory_partial") {
		t.Fatalf("manifest-only npm package left the inventory partial: %s", data)
	}
	names := map[string]string{}
	parents := map[string]string{}
	for _, c := range doc.Components {
		names[c.ID] = c.Name
		if c.Name == "@a/lib" && (c.PURL != "pkg:npm/%40a/lib@2.0.0" || c.PURLBasis != "ecosystem_inferred") {
			t.Fatalf("bundled npm package lost its identity: %#v", c)
		}
		if c.Name == "empty" && (c.PURL != "pkg:npm/empty@4.0.0" || len(c.Evidence) != 1 ||
			c.Evidence[0].Pointer != "/package/node_modules/empty/package.json") {
			t.Fatalf("manifest-only npm package lost its identity or evidence: %#v", c)
		}
		if c.Name == "outer" && (len(c.ArchiveReferences) != 1 || c.ArchiveReferences[0].Name != "other") {
			t.Fatal(c)
		}
	}
	for _, e := range doc.Edges {
		if e.Kind != "contains" {
			t.Fatal(e)
		}
		parents[names[e.To]] = names[e.From]
	}
	if len(names) != 4 || len(doc.Edges) != 3 || parents["inner"] != "@a/lib" || parents["@a/lib"] != "outer" || parents["empty"] != "outer" {
		t.Fatal(string(data))
	}
}

func TestNpmArchivePayloadWithoutManifestRemainsPartial(t *testing.T) {
	root := t.TempDir()
	archive := writeSdist(t, root, "bundle.tgz",
		sdistMember{"package/package.json", `{"name":"outer","version":"1.0.0"}`},
		sdistMember{"package/node_modules/empty/package.json", `{"name":"empty","version":"4.0.0"}`},
		sdistMember{"package/node_modules/unknown/index.js", "module.exports = 1"})
	data, err := exec.Command(executable, "scan", archive, "--format", "ravel-json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var doc model.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 || len(doc.Edges) != 1 || !hasArchiveIssue(doc, "archive_inventory_partial") {
		t.Fatal(string(data))
	}
}
