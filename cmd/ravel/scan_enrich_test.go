package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
)

const npmLeafURL = "https://registry.npmjs.org/leaf/1.2.3"
const npmLeafResponse = `{"name":"leaf","version":"1.2.3","dist":{"tarball":"https://registry.npmjs.org/leaf/-/leaf-1.2.3.tgz"},"repository":"https://github.com/acme/leaf"}`

func TestScanSkipsUnattributedNuGet(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "packages.lock.json")
	writeUpstreamInput(t, lock, []byte(`{"version":1,"dependencies":{"net8.0":{"Leaf":{"type":"Direct","resolved":"1.2.3"}}}}`))
	count := stubUpstreams(t, nil)
	output := filepath.Join(dir, "out.json")
	if rc := runScan([]string{lock, "--network", "allow", "--enrich", "--format", "ravel-json", "--output", output}); rc != 0 {
		t.Fatal(rc)
	}
	doc, err := readRavelDocument(output)
	if err != nil || len(doc.Components) != 1 || len(doc.Development) != 0 || count.Load() != 0 {
		t.Fatalf("unknown NuGet feed: %v, %d requests", err, count.Load())
	}
}

func TestScanRepositoryEnrichment(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	writeUpstreamInput(t, lock, []byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"leaf":"1.2.3"}},"node_modules/leaf":{"version":"1.2.3","resolved":"https://registry.npmjs.org/leaf/-/leaf-1.2.3.tgz"}}}`))
	count := stubUpstreams(t, map[string]string{npmLeafURL: npmLeafResponse})
	output := filepath.Join(t.TempDir(), "out.json")
	args := []string{lock, "--format", "ravel-json", "--output", output}
	for _, extra := range [][]string{{"--enrich"}, {"--max-requests", "1"}, {"--network", "allow", "--enrich", "--max-requests", "0"}} {
		if rc := runScan(append(args, extra...)); rc != 2 {
			t.Fatalf("flags %v: exit %d", extra, rc)
		}
	}
	if rc := runScan(args); rc != 0 {
		t.Fatal(rc)
	}
	base, err := readRavelDocument(output)
	if err != nil || len(base.Development) != 0 || count.Load() != 0 {
		t.Fatalf("offline scan: %v, requests %d", err, count.Load())
	}
	const want = "https://github.com/acme/leaf"
	for _, input := range [][]string{{lock}, {dir, "--all", "--recursive"}} {
		if rc := runScan(append(input, "--enrich", "--network", "allow", "--output", output, "--format", "ravel-json")); rc != 0 {
			t.Fatal(rc)
		}
		doc, err := readRavelDocument(output)
		if err != nil || len(doc.Development) != 1 || doc.Development[0].SafeURL != want || doc.Development[0].Occurrence != doc.Components[0].ID {
			t.Fatalf("enrichment %v: %v %+v", input, err, doc.Development)
		}
		if len(input) == 1 && (!reflect.DeepEqual(base.Components, doc.Components) || !reflect.DeepEqual(base.Origins, doc.Origins) || !reflect.DeepEqual(base.Edges, doc.Edges)) {
			t.Error("enrichment changed inventory")
		}
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		if rc := runScan([]string{lock, "--enrich", "--network", "allow", "--output", output, "--format", format}); rc != 0 {
			t.Fatal(rc)
		}
		data, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		var export struct {
			Components []struct{ ExternalReferences []struct{ Type, URL string } }
			Packages   []struct{ Comment string }
		}
		if err := json.Unmarshal(data, &export); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, component := range export.Components {
			for _, r := range component.ExternalReferences {
				found = found || r.Type == "vcs" && r.URL == want
			}
		}
		for _, p := range export.Packages {
			found = found || bytes.Contains([]byte(p.Comment), []byte(want))
		}
		if !found {
			t.Errorf("missing upstream in %s", format)
		}
	}
	if count.Load() != 4 {
		t.Errorf("got %d requests", count.Load())
	}
}

func TestScanEnrichInstalledImagePackage(t *testing.T) {
	archive := func(files map[string][]byte) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for path, data := range files {
			if err := w.WriteHeader(&tar.Header{Name: path, Mode: 0644, Size: int64(len(data))}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	layer := archive(map[string][]byte{
		"app/node_modules/leaf/package.json":     []byte(`{"name":"leaf","version":"1.2.3","_resolved":"https://registry.npmjs.org/leaf/-/leaf-1.2.3.tgz"}`),
		"app/node_modules/internal/package.json": []byte(`{"name":"internal","version":"1.2.3"}`),
		"app/node_modules/custom/package.json":   []byte(`{"name":"custom","version":"1.2.3","_resolved":"https://npm.pkg.github.com/custom/-/custom-1.2.3.tgz"}`),
	})
	config := fmt.Sprintf(`{"architecture":"arm64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["sha256:%x"]}}`, sha256.Sum256(layer))
	dir := t.TempDir()
	image, output := filepath.Join(dir, "image.tar"), filepath.Join(dir, "output.json")
	writeUpstreamInput(t, image, archive(map[string][]byte{
		"layer.tar": layer, "config.json": []byte(config),
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":[],"Layers":["layer.tar"]}]`),
	}))
	count := stubUpstreams(t, map[string]string{npmLeafURL: npmLeafResponse})
	if rc := runScan([]string{image, "--manager", "oci", "--no-cache", "--platform", "linux/arm64", "--enrich", "--network", "allow", "--format", "ravel-json", "--output", output}); rc != 0 {
		t.Fatal(rc)
	}
	doc, err := readRavelDocument(output)
	if err != nil || len(doc.Components) != 3 || count.Load() != 1 || len(doc.Development) != 1 || doc.Development[0].SafeURL != "https://github.com/acme/leaf" {
		t.Fatalf("image enrichment: %v %+v", err, doc.Development)
	}
}

func TestScanEnrichmentHonorsParentCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = upstreamTransport(func(r *http.Request) (*http.Response, error) {
		cancel()
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(time.Second):
			t.Error("metadata request outlived the command context")
			return nil, context.DeadlineExceeded
		}
	})
	doc := model.Document{Components: []model.Component{{ID: "n", Kind: "package", Name: "Leaf", Version: "1.2.3", PURL: "pkg:nuget/Leaf@1.2.3"}}}
	doc.Origins = []model.Origin{{Occurrence: "n", Kind: "declared_registry", Status: "declared", SafeURL: "https://api.nuget.org/v3/index.json"}}
	if err := prepareDocument(ctx, &doc, "out.json", "", documentOptions{Operation: "scan", upstreamRequests: 1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled enrichment: %v", err)
	}
}
