package integration_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/quality"
)

func qualityCLI(t *testing.T, want int, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(executable, args...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else {
			t.Fatal(err)
		}
	}
	if code != want {
		t.Fatalf("%v: exit %d want %d: %s", args, code, want, out)
	}
	return out
}

func qualityRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func qualityWrite(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestGenerationDeclarationsAndQualityCLI(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	dir := t.TempDir()
	input := filepath.Join("..", "testdata", "fixtures", "npm-v3")
	declaration := filepath.Join(dir, "declarations.json")
	qualityWrite(t, declaration, []byte(`{"schemaVersion":"1","organization":"SBOM Publisher","components":[{"ref":"root","supplier":{"name":"Application Distributor"},"manufacturer":{"name":"Application Maker"}}]}`))
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		t.Run(format, func(t *testing.T) {
			file := filepath.Join(dir, format+".json")
			qualityCLI(t, 0, "scan", input, "--format", format, "--output", file, "--author", "Example Author", "--author-email", "author@example.test", "--metadata", declaration)
			data := qualityRead(t, file)
			r, err := quality.Evaluate(data, quality.Profile)
			if err != nil || !r.Passed || !r.SchemaValid {
				t.Fatalf("%+v %v", r, err)
			}
			if !bytes.Contains(data, []byte("Application Distributor")) || !bytes.Contains(data, []byte("Application Maker")) || !bytes.Contains(data, []byte("operator_declared")) || !bytes.Contains(data, []byte("2023-11-14T22:13:20Z")) {
				t.Fatal("missing generation/entity evidence")
			}
			switch format {
			case "cyclonedx-json":
				var bom struct {
					Metadata struct {
						Component struct{ Supplier, Manufacturer struct{ Name string } }
					}
				}
				if err := json.Unmarshal(data, &bom); err != nil || bom.Metadata.Component.Supplier.Name != "Application Distributor" || bom.Metadata.Component.Manufacturer.Name != "Application Maker" {
					t.Fatalf("standard CycloneDX organization roles: %+v %v", bom, err)
				}
			case "spdx-json":
				var bom struct {
					Packages []struct {
						Supplier   string
						Originator string
					}
				}
				if err := json.Unmarshal(data, &bom); err != nil || len(bom.Packages) == 0 || bom.Packages[0].Supplier != "Organization: Application Distributor" || bom.Packages[0].Originator != "" {
					t.Fatalf("standard SPDX supplier role: %+v %v", bom, err)
				}
			}
			report := filepath.Join(dir, format+".validation.json")
			qualityCLI(t, 0, "validate", file, "--format", "json", "--output", report)
			var result quality.Result
			if err := json.Unmarshal(qualityRead(t, report), &result); err != nil || !result.Passed || result.Warnings == 0 {
				t.Fatalf("report: %+v %v", result, err)
			}
			qualityCLI(t, 2, "validate", file, "--output", file)
			if !bytes.Equal(data, qualityRead(t, file)) {
				t.Fatal("validation overwrote input")
			}
			qualityCLI(t, 2, "scan", input, "--format", format, "--output", declaration, "--metadata", declaration)
		})
	}
	file := filepath.Join(dir, "ravel-json.json")
	var doc model.Document
	if err := json.Unmarshal(qualityRead(t, file), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Tool.Name != "Ravel" || doc.Metadata.Tool.Version == "" || doc.Metadata.Organization != "SBOM Publisher" || doc.Root.Supplier.Name != "Application Distributor" {
		t.Fatalf("%+v", doc.Metadata)
	}
	for _, c := range doc.Components {
		if c.Supplier != nil || c.Manufacturer != nil {
			t.Fatal("inferred organization from registry metadata")
		}
	}
	doc.Metadata.Timestamp = ""
	broken, _ := json.Marshal(doc)
	qualityWrite(t, file, broken)
	qualityCLI(t, 3, "validate", file, "--format", "json", "--output", filepath.Join(dir, "failed.json"))
	qualityCLI(t, 2, "validate", file, "--profile", "unknown")
	qualityWrite(t, file, []byte("{"))
	qualityCLI(t, 1, "validate", file)
}

func TestGenerationMergeAndRecursiveLifecycle(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	dir := t.TempDir()
	a, b := filepath.Join(dir, "npm.json"), filepath.Join(dir, "bundler.json")
	for _, c := range []struct{ fixture, output string }{{"npm-v3", a}, {"bundler-basic", b}} {
		qualityCLI(t, 0, "scan", filepath.Join("..", "testdata", "fixtures", c.fixture), "--format", "ravel-json", "--output", c.output, "--author", "Original Author")
	}
	merged := filepath.Join(dir, "merged.json")
	qualityCLI(t, 0, "merge", "--name", "combined", "--format", "ravel-json", "--output", merged, a, b)
	var doc model.Document
	if err := json.Unmarshal(qualityRead(t, merged), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Operation != "merge" || len(doc.Metadata.Previous) != 2 || len(doc.Metadata.Authors) != 0 || doc.Metadata.Previous[0].Authors[0].Name != "Original Author" || strings.Join(doc.Metadata.Lifecycles, ",") != "pre-build" {
		t.Fatalf("merge provenance: %+v", doc.Metadata)
	}
	if r, err := quality.Evaluate(qualityRead(t, merged), quality.Profile); err != nil || !r.Passed {
		t.Fatalf("merge profile %+v %v", r, err)
	}
	qualityCLI(t, 0, "scan", filepath.Join("..", "testdata", "fixtures", "npm-v3"), "--all", "--recursive", "--format", "ravel-json", "--output", filepath.Join(dir, "all.json"))
	if r, err := quality.Evaluate(qualityRead(t, filepath.Join(dir, "all.json")), quality.Profile); err != nil || !r.Passed {
		t.Fatalf("recursive profile %+v %v", r, err)
	}
}

func TestCachedAnalysisGetsFreshGenerationAndDeclarations(t *testing.T) {
	image := ociTestLayout(t)
	manifest := ociTestImage(t, image, "linux", "arm64", []ociTestLayer{{entries: []ociTestEntry{{name: "var/lib/dpkg/status", data: ociTestStatus(t, "dpkg-basic")}}}})
	ociTestIndex(t, image, manifest)
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	a, b := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	qualityCLI(t, 0, "scan", image, "--cache-dir", cache, "--format", "ravel-json", "--output", a, "--author", "First Author")
	t.Setenv("SOURCE_DATE_EPOCH", "1700000001")
	declaration := filepath.Join(dir, "declared.json")
	qualityWrite(t, declaration, []byte(`{"schemaVersion":"1","components":[{"ref":"root","supplier":{"name":"New Supplier"}}]}`))
	out := qualityCLI(t, 0, "scan", image, "--cache-dir", cache, "--format", "ravel-json", "--output", b, "--author", "Second Author", "--metadata", declaration)
	if !strings.Contains(string(out), "using cached image analysis") {
		t.Fatal("did not reuse cached analysis")
	}
	var first, second model.Document
	if err := json.Unmarshal(qualityRead(t, a), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(qualityRead(t, b), &second); err != nil {
		t.Fatal(err)
	}
	if second.Metadata.Timestamp == first.Metadata.Timestamp || second.Metadata.Authors[0].Name != "Second Author" || len(second.Metadata.Previous) != 0 || second.Root.Supplier.Name != "New Supplier" || strings.Join(second.Metadata.Lifecycles, ",") != "post-build" {
		t.Fatalf("stale generation metadata: %+v", second.Metadata)
	}
	files, _ := filepath.Glob(filepath.Join(cache, "images-v1", "*.json.gz"))
	if len(files) != 1 {
		t.Fatalf("cache: %v", files)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	var cached map[string]json.RawMessage
	if err := json.NewDecoder(g).Decode(&cached); err != nil {
		t.Fatal(err)
	}
	// Cache envelope field names are internal; check all serialized data for
	// operator metadata rather than binding the test to that envelope layout.
	for _, v := range cached {
		if bytes.Contains(v, []byte("First Author")) || bytes.Contains(v, []byte("Second Author")) || bytes.Contains(v, []byte("New Supplier")) {
			t.Fatal("operator metadata persisted in analysis cache")
		}
	}
}
