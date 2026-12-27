package integration_test

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/quality"
	"github.com/Pirikara/Ravel/internal/sbomschema"
)

func kubernetesImages(t *testing.T) (string, map[string]string) {
	t.Helper()
	server := httptest.NewServer(registry.New())
	t.Cleanup(server.Close)
	host := strings.TrimPrefix(server.URL, "http://")
	out := map[string]string{}
	status := "Package: shared\nStatus: install ok installed\nArchitecture: " + runtime.GOARCH + "\nVersion: 1.2.3\nDescription: Authored package metadata\n\n"
	for _, item := range []struct{ path, status string }{{"prepare:1", status}, {"web:2", status + "Package: web-only\nStatus: install ok installed\nArchitecture: " + runtime.GOARCH + "\nVersion: 2.4.0\nDescription: Authored package metadata\n\n"}} {
		dir := ociTestLayout(t)
		manifest := ociTestImage(t, dir, "linux", runtime.GOARCH, []ociTestLayer{{entries: []ociTestEntry{{name: "var/lib/dpkg/status", data: []byte(item.status)}}}})
		ociTestIndex(t, dir, manifest)
		l, err := layout.FromPath(dir)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := v1.NewHash(manifest.Digest)
		if err != nil {
			t.Fatal(err)
		}
		img, err := l.Image(hash)
		if err != nil {
			t.Fatal(err)
		}
		ref, err := name.NewTag(host+"/"+item.path, name.Insecure)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, img); err != nil {
			t.Fatal(err)
		}
		out[item.path] = ref.Context().Name() + "@" + manifest.Digest
	}
	return host, out
}

func TestKubernetesManifestImageSBOM(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	host, pinned := kubernetesImages(t)
	input := qualityRead(t, filepath.Join("..", "testdata", "kubernetes", "workloads.yaml"))
	input = []byte(strings.ReplaceAll(string(input), "registry.example.invalid", host))
	dir := t.TempDir()
	manifest := filepath.Join(dir, "rendered.yaml")
	qualityWrite(t, manifest, input)
	output := filepath.Join(dir, "sbom.json")
	args := []string{"scan", manifest, "--manager", "kubernetes", "--allow-network", "--max-requests", "0", "--platform", "linux/" + runtime.GOARCH, "--no-cache", "--output", output}
	qualityCLI(t, 0, append(args, "--format", "ravel-json")...)
	var doc model.Document
	if err := json.Unmarshal(qualityRead(t, output), &doc); err != nil {
		t.Fatal(err)
	}
	workloads, containers, images, packages := 0, 0, 0, 0
	ids := map[string]model.Component{}
	for _, c := range doc.Components {
		ids[c.ID] = c
		if c.Kubernetes != nil {
			if c.Kubernetes.Container == "" {
				workloads++
			} else {
				containers++
			}
		}
		if c.Image != nil {
			images++
			if c.Image.Reference != pinned["prepare:1"] && c.Image.Reference != pinned["web:2"] {
				t.Fatalf("unbound image: %#v", c)
			}
		}
		if c.Kind == "package" {
			packages++
		}
	}
	if workloads != 2 || containers != 4 || images != 2 || packages != 3 {
		t.Fatalf("unexpected inventory: workloads=%d containers=%d images=%d packages=%d", workloads, containers, images, packages)
	}
	if len(doc.Coverage.Inputs) != 2 || doc.Coverage.Manager != "kubernetes" {
		t.Fatalf("coverage lost inputs: %#v", doc.Coverage)
	}
	shared := map[string]bool{}
	contained := 0
	for _, e := range doc.Edges {
		if e.Kind == "contains" {
			contained++
		}
		if e.Kind == "contains" && ids[e.From].Image != nil && ids[e.To].Name == "shared" {
			shared[e.From] = true
		}
	}
	if contained != 9 {
		t.Fatalf("expected 9 containment edges, got %d", contained)
	}
	if len(shared) != 2 {
		t.Fatal("same-coordinate packages from different images were merged")
	}
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		t.Run(format, func(t *testing.T) {
			report := filepath.Join(dir, "coverage.json")
			qualityCLI(t, 0, append(args, "--format", format, "--report", report)...)
			data := qualityRead(t, output)
			var raw any
			if err := json.Unmarshal(data, &raw); err != nil {
				t.Fatal(err)
			}
			if err := sbomschema.Validate(format, raw); err != nil {
				t.Fatalf("invalid schema: %v", err)
			}
			result, err := quality.Evaluate(data, quality.Profile)
			if err != nil || result.Errors != 0 {
				t.Fatalf("invalid identities/relationships: %+v %v", result, err)
			}
			if !strings.Contains(string(data), "demo") || !strings.Contains(string(data), "initContainers") || !strings.Contains(string(data), pinned["prepare:1"]) {
				t.Fatal("declaration or image identity lost during export")
			}
			if format != "ravel-json" {
				if err := checkImageLosses(doc, format, qualityRead(t, report)); err != nil {
					t.Fatal(err)
				}
				if err := compareImageFacts(doc, format, data); err != nil {
					t.Fatal(err)
				}
			}
			if format == "cyclonedx-json" {
				checkCycloneDXLinks(t, data, doc)
				assertKubernetesCycloneDX(t, data)
			}
			if format == "spdx-json" {
				checkSPDXLinks(t, data, doc, -1)
			}
		})
	}
	// The collector's native output is deterministic with a fixed creation time.
	qualityCLI(t, 0, append(args, "--format", "ravel-json")...)
	first := string(qualityRead(t, output))
	qualityCLI(t, 0, append(args, "--format", "ravel-json")...)
	if string(qualityRead(t, output)) != first {
		t.Fatal("identical deployment scan changed")
	}
	// Streamed rendered manifests use the same normal scanner and registry path.
	stream := exec.Command(executable, "scan", "-", "--manager", "kubernetes", "--network", "allow", "--platform", "linux/"+runtime.GOARCH, "--format", "ravel-json")
	stream.Stdin = strings.NewReader(string(input))
	if out, err := stream.CombinedOutput(); err != nil || !strings.Contains(string(out), "kubernetes:image:") {
		t.Fatalf("stdin scan: %v %s", err, out)
	}
}

func assertKubernetesCycloneDX(t *testing.T, data []byte) {
	t.Helper()
	type component struct {
		Ref        string `json:"bom-ref"`
		Name       string
		Type       string
		Components []json.RawMessage
	}
	var bom struct {
		Metadata     struct{ Component component }
		Components   []json.RawMessage
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{bom.Metadata.Component.Ref: true}
	images := 0
	containedPackages := 0
	var walk func(json.RawMessage)
	walk = func(raw json.RawMessage) {
		var c component
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		if seen[c.Ref] {
			t.Fatalf("duplicate bom-ref %s", c.Ref)
		}
		seen[c.Ref] = true
		if c.Type == "container" {
			images++
			containedPackages += len(c.Components)
		}
		for _, child := range c.Components {
			walk(child)
		}
	}
	for _, raw := range bom.Metadata.Component.Components {
		walk(raw)
	}
	for _, raw := range bom.Components {
		walk(raw)
	}
	if images != 2 || containedPackages != 3 || len(seen) != 12 {
		t.Fatalf("CycloneDX hierarchy lost: images=%d packages=%d refs=%d", images, containedPackages, len(seen))
	}
	for _, d := range bom.Dependencies {
		if !seen[d.Ref] {
			t.Fatal("unknown dependency ref")
		}
		for _, to := range d.DependsOn {
			if !seen[to] {
				t.Fatal("unknown dependency target")
			}
		}
	}
}

func TestKubernetesInputPolicyAndEmptyState(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join("..", "testdata", "kubernetes", "config-only.yaml")
	output := filepath.Join(dir, "output.json")
	args := []string{"scan", input, "--manager", "kubernetes", "--format", "ravel-json", "--output", output}
	qualityCLI(t, 2, args...)
	qualityCLI(t, 2, append(args, "--network", "allow")...)
	qualityCLI(t, 0, append(args, "--network", "allow", "--platform", "linux/amd64", "--strict")...)
	var doc model.Document
	if err := json.Unmarshal(qualityRead(t, output), &doc); err != nil || len(doc.Components) != 0 {
		t.Fatalf("config string became a package: %v %#v", err, doc)
	}
	for _, file := range []string{"unrendered.yaml", "duplicate-key.yaml", "missing-image.yaml", "truncated.yaml", "empty.yaml", "alias.yaml"} {
		t.Run(file, func(t *testing.T) {
			qualityCLI(t, 1, "scan", filepath.Join("..", "testdata", "kubernetes", file), "--manager", "kubernetes", "--network", "allow", "--platform", "linux/amd64")
		})
	}
	qualityCLI(t, 3, "scan", filepath.Join("..", "testdata", "kubernetes", "custom-resource.yaml"), "--manager", "kubernetes", "--network", "allow", "--platform", "linux/amd64", "--strict")
	copy := filepath.Join(dir, "input.yaml")
	qualityWrite(t, copy, qualityRead(t, input))
	qualityCLI(t, 2, "scan", copy, "--manager", "kubernetes", "--network", "allow", "--platform", "linux/amd64", "--output", copy)
	if _, err := os.Stat(output); err != nil {
		t.Fatal(err)
	}
	manifests := filepath.Join(dir, "manifests")
	if err := os.Mkdir(manifests, 0700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(manifests, "resource.yaml")
	original := qualityRead(t, input)
	qualityWrite(t, inside, original)
	for _, target := range []string{inside, filepath.Join(manifests, "sbom.json")} {
		qualityCLI(t, 2, "scan", manifests, "--manager", "kubernetes", "--network", "allow", "--platform", "linux/amd64", "--output", target)
	}
	if string(qualityRead(t, inside)) != string(original) {
		t.Fatal("directory scan overwrote a manifest")
	}
	qualityCLI(t, 0, "scan", manifests, "--manager", "kubernetes", "--network", "allow", "--platform", "linux/amd64", "--output", output)
}
