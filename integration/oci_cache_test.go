package integration_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func cacheTestEqualCLI(t *testing.T, input, cache string, options ...string) {
	t.Helper()
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		var expected []byte
		for i, mode := range []string{"disabled", "cold", "warm"} {
			// Each format starts with an empty cache to test both paths.
			dir := filepath.Join(cache, format)
			a := append([]string{"scan", input, "--cache-dir", dir, "--format", format}, options...)
			if mode == "disabled" {
				a = append(a, "--no-cache")
			}
			cmd := exec.Command(executable, a...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			data, err := cmd.Output()
			if err != nil {
				t.Fatalf("%s/%s: %v: %s", format, mode, err, stderr.String())
			}
			if i == 0 {
				expected = data
			} else if !bytes.Equal(expected, data) {
				t.Fatalf("%s/%s changed complete output", format, mode)
			}
			hit := strings.Contains(stderr.String(), "using cached image analysis")
			if hit != (mode == "warm") {
				t.Fatalf("%s/%s cache state wrong: %s", format, mode, stderr.String())
			}
		}
	}
}

func TestImageCachePreservesFormatsAndRecovers(t *testing.T) {
	image := ociTestLayout(t)
	layers := []ociTestLayer{
		{gzip: true, entries: []ociTestEntry{{name: "var/lib/dpkg/status", data: ociTestStatus(t, "dpkg-basic")}}},
		{entries: []ociTestEntry{{name: "var/lib/dpkg/.wh.status"}, {name: "var/lib/dpkg/status", data: ociTestStatus(t, "dpkg-versioned-provide")}}},
	}
	manifest := ociTestImage(t, image, "linux", "arm64", layers)
	ociTestIndex(t, image, manifest)
	archive := ociTestArchive(t, image, "sample.oci.tar")
	docker := dockerTestArchive(t, "sample.docker.tar", dockerTestEntries(t, layers))
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gz := filepath.Join(t.TempDir(), "sample.oci.tar.gz")
	if err := os.WriteFile(gz, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	for label, input := range map[string]string{"layout": image, "oci-archive": archive, "docker-archive": docker, "gzip": gz} {
		t.Run(label, func(t *testing.T) { cacheTestEqualCLI(t, input, t.TempDir()) })
	}
	cache := t.TempDir()
	first, out, code := ociTestScan(t, archive, "--cache-dir", cache)
	if code != 0 || first.Coverage.Packages != 2 {
		t.Fatalf("initial scan: %d %s", code, out)
	}
	files, err := filepath.Glob(filepath.Join(cache, "images-v1", "*.json.gz"))
	if err != nil || len(files) != 1 {
		t.Fatalf("cache entries: %v %v", files, err)
	}
	if err := os.WriteFile(files[0], []byte("incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{true, false} {
		args := []string{"--cache-dir", cache}
		if disabled {
			args = append(args, "--no-cache")
		}
		got, out, code := ociTestScan(t, archive, args...)
		if code != 0 || got.Coverage.Packages != 2 || strings.Contains(out, "using cached") {
			t.Fatalf("recovery: %d %s", code, out)
		}
		if disabled {
			b, _ := os.ReadFile(files[0])
			if string(b) != "incomplete" {
				t.Fatal("--no-cache wrote cache")
			}
		}
	}
	if _, out, code := ociTestScan(t, archive, "--cache-dir", cache); code != 0 || !strings.Contains(out, "using cached") {
		t.Fatalf("recovered cache not reused: %d %s", code, out)
	}
	strictOutput := filepath.Join(t.TempDir(), "strict.json")
	output, err := exec.Command(executable, "scan", archive, "--cache-dir", cache, "--strict", "--format", "ravel-json", "--output", strictOutput).CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 3 || !strings.Contains(string(output), "using cached") {
		t.Fatalf("cache changed strict-mode exit: %v %s", err, output)
	}
	if b, err := os.ReadFile(strictOutput); err != nil || len(b) == 0 {
		t.Fatal("strict cached scan did not write its output")
	}
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, out, code := ociTestScan(t, archive, "--cache-dir", blocked); code != 0 || got.Coverage.Packages != 2 {
		t.Fatalf("unavailable cache prevented scan: %d %s", code, out)
	}
}

func TestImageCacheInputAndPlatformChanges(t *testing.T) {
	image := ociTestLayout(t)
	first := ociTestImage(t, image, "linux", "arm64", []ociTestLayer{{entries: []ociTestEntry{{name: "var/lib/dpkg/status", data: ociTestStatus(t, "dpkg-basic")}}}})
	second := ociTestImage(t, image, "linux", "amd64", []ociTestLayer{{entries: []ociTestEntry{{name: "var/lib/dpkg/status", data: ociTestStatus(t, "dpkg-versioned-provide")}}}})
	ociTestIndex(t, image, first, second)
	cache := t.TempDir()
	for _, p := range []struct {
		arch     string
		packages int
	}{{"arm64", 4}, {"amd64", 2}} {
		for i := range 2 {
			doc, out, code := ociTestScan(t, image, "--platform", "linux/"+p.arch, "--cache-dir", cache)
			if code != 0 || doc.Coverage.Packages != p.packages || strings.Contains(out, "using cached") != (i == 1) {
				t.Fatalf("platform %s: %d %s %#v", p.arch, code, out, doc.Coverage)
			}
		}
	}
	// Replacing an archive at the same path must change its analysis.
	ociTestIndex(t, image, first)
	archive := ociTestArchive(t, image, "same.oci.tar")
	if doc, out, code := ociTestScan(t, archive, "--cache-dir", cache); code != 0 || doc.Coverage.Packages != 4 {
		t.Fatalf("archive: %d %s", code, out)
	}
	ociTestIndex(t, image, second)
	replacement := ociTestArchive(t, image, "new.oci.tar")
	b, err := os.ReadFile(replacement)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := os.Stat(archive)
	if err != nil || prior.Size() != int64(len(b)) {
		t.Fatalf("same-size replacement fixture: %v", err)
	}
	if err := os.WriteFile(archive, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(archive, prior.ModTime(), prior.ModTime()); err != nil {
		t.Fatal(err)
	}
	if doc, out, code := ociTestScan(t, archive, "--cache-dir", cache); code != 0 || doc.Coverage.Packages != 2 || strings.Contains(out, "using cached") {
		t.Fatalf("changed archive reused result: %d %s", code, out)
	}
	// A local layout still verifies its referenced bytes on a cache hit.
	ociTestIndex(t, image, first)
	if _, out, code := ociTestScan(t, image, "--platform", "linux/arm64", "--cache-dir", cache); code != 0 {
		t.Fatalf("prime layout cache: %d %s", code, out)
	}
	if _, out, code := ociTestScan(t, image, "--platform", "linux/arm64", "--cache-dir", cache); code != 0 || !strings.Contains(out, "using cached") {
		t.Fatalf("layout cache not primed: %d %s", code, out)
	}
	var manifest struct {
		Layers []ociTestDescriptor `json:"layers"`
	}
	manifestData, err := os.ReadFile(filepath.Join(image, "blobs", "sha256", strings.TrimPrefix(first.Digest, "sha256:")))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(image, "blobs", "sha256", strings.TrimPrefix(manifest.Layers[0].Digest, "sha256:"))
	b, err = os.ReadFile(blob)
	if err != nil {
		t.Fatal(err)
	}
	b[0] ^= 1
	if err := os.WriteFile(blob, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, code := ociTestScan(t, image, "--platform", "linux/arm64", "--cache-dir", cache); code != 1 || !strings.Contains(out, "digest mismatch") {
		t.Fatalf("cached layout skipped blob verification: %d %s", code, out)
	}
}

func TestImageCacheDockerDaemonTagChanges(t *testing.T) {
	makeArchive := func(fixture string) string {
		return dockerTestArchive(t, "sample.docker.tar", dockerTestEntries(t, []ociTestLayer{{entries: []ociTestEntry{{name: "var/lib/dpkg/status", data: ociTestStatus(t, fixture)}}}}))
	}
	archive := makeArchive("dpkg-basic")
	bin := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" != image ] || [ \"$2\" != save ]; then exit 2; fi\nprintf 'save\\n' >> \"$RAVEL_TEST_DOCKER_CALLS\"\nexec cat \"$RAVEL_TEST_DOCKER_ARCHIVE\"\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(t.TempDir(), "calls")
	t.Setenv("RAVEL_TEST_DOCKER_ARCHIVE", archive)
	t.Setenv("RAVEL_TEST_DOCKER_CALLS", calls)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cache := t.TempDir()
	for i := range 2 {
		doc, out, code := ociTestScan(t, "sample:tag", "--image-source", "docker", "--cache-dir", cache)
		if code != 0 || doc.Coverage.Packages != 4 || doc.Source != "docker:sample:tag" || strings.Contains(out, "using cached") != (i == 1) {
			t.Fatalf("docker cache: %d %s %#v", code, out, doc.Coverage)
		}
	}
	replacement, err := os.ReadFile(makeArchive("dpkg-versioned-provide"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	if doc, out, code := ociTestScan(t, "sample:tag", "--image-source", "docker", "--cache-dir", cache); code != 0 || doc.Coverage.Packages != 2 || strings.Contains(out, "using cached") {
		t.Fatalf("changed daemon image reused cache: %d %s", code, out)
	}
	if data, err := os.ReadFile(calls); err != nil || strings.Count(string(data), "save") != 3 {
		t.Fatal("warm scan did not consult Docker")
	}
}

func TestImageCacheRegistryResolvesTagsAndPlatforms(t *testing.T) {
	image := ociTestLayout(t)
	arch := runtime.GOARCH
	other := "amd64"
	if arch == other {
		other = "arm64"
	}
	makeImage := func(arch, fixture string) v1.Image {
		d := ociTestImage(t, image, "linux", arch, []ociTestLayer{{gzip: true, entries: []ociTestEntry{{name: "var/lib/dpkg/status", data: ociTestStatus(t, fixture)}}}})
		ociTestIndex(t, image, d)
		p, err := layout.FromPath(image)
		if err != nil {
			t.Fatal(err)
		}
		h, err := v1.NewHash(d.Digest)
		if err != nil {
			t.Fatal(err)
		}
		img, err := p.Image(h)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	a, b := makeImage(arch, "dpkg-basic"), makeImage(other, "dpkg-versioned-provide")
	index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: a, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: arch}}}, mutate.IndexAddendum{Add: b, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: other}}})
	var blobReads, manifestReads atomic.Int64
	var unavailable atomic.Bool
	handler := registry.New()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/manifests/") {
			manifestReads.Add(1)
			if unavailable.Load() {
				http.NotFound(w, r)
				return
			}
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/") {
			blobReads.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	reference := strings.TrimPrefix(server.URL, "http://") + "/ravel/cached:tag"
	ref, err := name.ParseReference(reference, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, index); err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	first, out, code := ociTestScan(t, reference, "--cache-dir", cache)
	if code != 0 || first.Coverage.Packages != 4 {
		t.Fatalf("registry first scan: %d %s", code, out)
	}
	blobs, manifests := blobReads.Load(), manifestReads.Load()
	if blobs == 0 {
		t.Fatal("initial scan did not fetch blobs")
	}
	if doc, out, code := ociTestScan(t, reference, "--cache-dir", cache); code != 0 || doc.Source != first.Source || !strings.Contains(out, "using cached") || blobReads.Load() != blobs || manifestReads.Load() <= manifests {
		t.Fatalf("registry warm scan: %d %s", code, out)
	}
	if doc, out, code := ociTestScan(t, reference, "--platform", "linux/"+other, "--cache-dir", cache); code != 0 || doc.Coverage.Packages != 2 || strings.Contains(out, "using cached") {
		t.Fatalf("registry platform: %d %s", code, out)
	}
	if err := remote.Write(ref, makeImage(arch, "dpkg-versioned-provide")); err != nil {
		t.Fatal(err)
	}
	if doc, out, code := ociTestScan(t, reference, "--cache-dir", cache); code != 0 || doc.Coverage.Packages != 2 || doc.Source == first.Source || strings.Contains(out, "using cached") {
		t.Fatalf("updated registry tag: %d %s", code, out)
	}
	unavailable.Store(true)
	if _, out, code := ociTestScan(t, reference, "--cache-dir", cache); code != 1 || strings.Contains(out, "using cached") {
		t.Fatalf("registry resolution skipped: %d %s", code, out)
	}
}
