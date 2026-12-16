package integration_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestEmbeddedJARs(t *testing.T) {
	zipBytes := func(entries ...gemTestEntry) []byte {
		t.Helper()
		var buf bytes.Buffer
		w := zip.NewWriter(&buf)
		for _, entry := range entries {
			f, err := w.Create(entry.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.Write(entry.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	leaf := zipBytes(gemTestEntry{"META-INF/maven/example/leaf/pom.properties", []byte("groupId=example\nartifactId=leaf\nversion=2.0\n")})
	unknown := zipBytes(gemTestEntry{"META-INF/MANIFEST.MF", []byte("Manifest-Version: 1.0\r\n\r\n")})
	contents := zipBytes(
		gemTestEntry{"host.nuspec", []byte("<package><metadata><id>host</id><version>1.0</version></metadata></package>")},
		gemTestEntry{"one/leaf.jar", leaf}, gemTestEntry{"two/leaf.JAR", leaf}, gemTestEntry{"opaque.jar", unknown},
		gemTestEntry{"duplicate.jar", leaf}, gemTestEntry{"duplicate.jar", unknown},
		gemTestEntry{"invalid.jar", []byte("text")}, gemTestEntry{"zipped.jar", zipBytes(gemTestEntry{"README", []byte("unrelated")})})
	file := filepath.Join(t.TempDir(), "host.nupkg")
	if err := os.WriteFile(file, contents, 0600); err != nil {
		t.Fatal(err)
	}
	scan := func(format string) []byte {
		t.Helper()
		data, err := exec.Command(executable, "scan", file, "--format", format).Output()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var doc model.Document
	if err := json.Unmarshal(scan("ravel-json"), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 4 || len(doc.Edges) != 3 || !hasArchiveIssue(doc, "archive_inventory_partial") || !hasArchiveIssue(doc, "artifact_identity_unresolved") {
		t.Fatalf("unexpected inventory: %+v", doc)
	}
	paths := map[string]string{}
	var parent string
	for _, c := range doc.Components {
		switch c.Name {
		case "host":
			parent = c.ID
			continue
		case "example:leaf":
			if c.Version != "2.0" || c.Kind != "package" || c.Hashes[0].Content != fmt.Sprintf("%x", sha256.Sum256(leaf)) {
				t.Fatal(c)
			}
		case "opaque.jar":
			if c.Kind != "file" || c.Version != "" || c.PURL != "" || c.Hashes[0].Content != fmt.Sprintf("%x", sha256.Sum256(unknown)) {
				t.Fatal(c)
			}
		default:
			t.Fatal(c)
		}
		paths[c.Evidence[0].Pointer] = c.ID
	}
	for _, e := range doc.Edges {
		if e.Kind != "contains" || e.From != parent || paths[e.Evidence.Pointer] != e.To {
			t.Fatal(e)
		}
	}
	if len(paths) != 3 || paths["/one/leaf.jar"] == paths["/two/leaf.JAR"] || paths["/opaque.jar"] == "" {
		t.Fatal(paths)
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		data := scan(format)
		var body map[string]any
		if err := json.Unmarshal(data, &body); err != nil {
			t.Fatal(err)
		}
		validateMergedSBOMSchema(t, format, body)
		if !strings.Contains(string(data), "opaque.jar") || !strings.Contains(string(data), fmt.Sprintf("%x", sha256.Sum256(unknown))) {
			t.Fatalf("lost file in %s", format)
		}
		if format == "cyclonedx-json" {
			top := body["components"].([]any)
			if len(top) != 1 || len(top[0].(map[string]any)["components"].([]any)) != 3 {
				t.Fatal(string(data))
			}
		} else if strings.Count(string(data), `"CONTAINS"`) != 3 {
			t.Fatal(string(data))
		}
	}
}
