package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
)

const npmLeafURL = "https://registry.npmjs.org/leaf/1.2.3"
const npmLeafResponse = `{"name":"leaf","version":"1.2.3","dist":{"tarball":"https://registry.npmjs.org/leaf/-/leaf-1.2.3.tgz"},"repository":"https://github.com/acme/leaf"}`

func TestScanInfersNuGetRegistry(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "packages.lock.json")
	writeUpstreamInput(t, lock, []byte(`{"version":1,"dependencies":{"net8.0":{"Leaf":{"type":"Direct","resolved":"1.2.3"}}}}`))
	count := stubUpstreams(t, map[string]string{nugetEndpoint: nugetResponse})
	output := filepath.Join(dir, "out.json")
	if rc := runScan([]string{lock, "--allow-network", "--format", "ravel-json", "--output", output}); rc != 0 {
		t.Fatal(rc)
	}
	doc, err := readRavelDocument(output)
	if err != nil || len(doc.Components) != 1 || len(doc.Origins) != 0 || len(doc.Development) != 1 || doc.Development[0].Status != "inferred_from_default_registry" || doc.Development[0].SafeURL != "https://github.com/acme/nuget" || count.Load() != 1 {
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
	for _, extra := range [][]string{{"--enrich"}, {"--network", "deny", "--allow-network"}, {"--allow-network=false", "--network", "allow"}, {"--allow-network", "--enrich"}, {"--max-requests", "1"}, {"--network", "allow", "--enrich", "--max-requests", "0"}, {"--allow-network", "--max-requests", "-1"}} {
		if rc := runScan(append(args, extra...)); rc != 2 {
			t.Fatalf("flags %v: exit %d", extra, rc)
		}
	}
	for _, flags := range [][]string{nil, {"--allow-network", "--max-requests", "0"}} {
		if rc := runScan(append(args, flags...)); rc != 0 {
			t.Fatal(rc)
		}
	}
	base, err := readRavelDocument(output)
	if err != nil || len(base.Development) != 0 || count.Load() != 0 {
		t.Fatalf("offline scan: %v, requests %d", err, count.Load())
	}
	const want = "https://github.com/acme/leaf"
	for _, input := range [][]string{{lock}, {dir, "--all", "--recursive"}} {
		if rc := runScan(append(input, "--allow-network", "--output", output, "--format", "ravel-json")); rc != 0 {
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
		if rc := runScan([]string{lock, "--allow-network", "--output", output, "--format", format}); rc != 0 {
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
	if rc := runScan(append(args, "--network", "allow", "--enrich")); rc != 0 {
		t.Fatalf("legacy scan: exit %d", rc)
	}
	if count.Load() != 5 {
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
		"app/node_modules/leaf/package.json":   []byte(`{"name":"leaf","version":"1.2.3","_resolved":"https://registry.npmjs.org/leaf/-/leaf-1.2.3.tgz"}`),
		"app/node_modules/plain/package.json":  []byte(`{"name":"plain","version":"1.2.3"}`),
		"app/node_modules/custom/package.json": []byte(`{"name":"custom","version":"1.2.3","_resolved":"https://npm.pkg.github.com/custom/-/custom-1.2.3.tgz"}`),
	})
	config := fmt.Sprintf(`{"architecture":"arm64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["sha256:%x"]}}`, sha256.Sum256(layer))
	dir := t.TempDir()
	image, output := filepath.Join(dir, "image.tar"), filepath.Join(dir, "output.json")
	writeUpstreamInput(t, image, archive(map[string][]byte{
		"layer.tar": layer, "config.json": []byte(config),
		"manifest.json": []byte(`[{"Config":"config.json","RepoTags":[],"Layers":["layer.tar"]}]`),
	}))
	count := stubUpstreams(t, map[string]string{
		npmLeafURL:                               npmLeafResponse,
		"https://registry.npmjs.org/plain/1.2.3": `{"name":"plain","version":"1.2.3","repository":"https://github.com/acme/plain"}`,
	})
	if rc := runScan([]string{image, "--manager", "oci", "--no-cache", "--platform", "linux/arm64", "--allow-network", "--format", "ravel-json", "--output", output}); rc != 0 {
		t.Fatal(rc)
	}
	doc, err := readRavelDocument(output)
	if err != nil || len(doc.Components) != 3 || count.Load() != 2 || len(doc.Development) != 2 {
		t.Fatalf("image enrichment: %v %+v", err, doc.Development)
	}
	got := map[string]string{}
	for _, d := range doc.Development {
		got[d.SafeURL] = d.Status
	}
	if got["https://github.com/acme/leaf"] != "registry_metadata" || got["https://github.com/acme/plain"] != "inferred_from_default_registry" {
		t.Errorf("image sources: %v", got)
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

func TestRegistrySettingsPreventDefaultLookups(t *testing.T) {
	const nuget = `{"version":1,"dependencies":{"net8.0":{"Leaf":{"type":"Direct","resolved":"1.2.3"}}}}`
	const npm = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"leaf":"1.2.3"}},"node_modules/leaf":{"version":"1.2.3"}}}`
	for _, tc := range []struct{ config, settings, file, data string }{
		{"NuGet.Config", `<configuration><packageSources><add key="private" value="https://private.example/index.json"/></packageSources></configuration>`, "packages.lock.json", nuget},
		{".npmrc", "registry=https://private.example/", "package-lock.json", npm},
		{".yarnrc.yml", "npmRegistryServer: https://private.example/", "package-lock.json", npm},
		{"", "", "project.assets.json", `{"version":3,"targets":{"net8.0":{"Leaf/1.2.3":{"type":"package"}}},"project":{"restore":{"sources":{"https://private.example/index.json":{}}}}}`},
	} {
		t.Run(tc.file+tc.config, func(t *testing.T) {
			root := t.TempDir()
			if tc.config != "" {
				writeUpstreamInput(t, filepath.Join(root, tc.config), []byte(tc.settings))
			}
			child := filepath.Join(root, "sub")
			if err := os.Mkdir(child, 0700); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(child, tc.file)
			writeUpstreamInput(t, lock, []byte(tc.data))
			out := filepath.Join(t.TempDir(), "scan.json")
			count := stubUpstreams(t, nil)
			args := []string{root, "--all", "--recursive"}
			if tc.config == "" {
				args = []string{lock}
			}
			if rc := runScan(append(args, "--allow-network", "--format", "ravel-json", "--output", out)); rc != 0 {
				t.Fatalf("scan returned %d", rc)
			}
			doc, err := readRavelDocument(out)
			if err != nil || len(doc.Components) != 1 || !doc.Components[0].RegistryAmbiguous || len(doc.Origins) != 0 {
				t.Fatalf("registry config %v %+v", err, doc.Components)
			}
			if rc := runEnrich([]string{out, "--allow-network", "--ecosystem", "all", "--output", out + ".json"}); rc != 0 || count.Load() != 0 {
				t.Fatalf("enrich returned %d requests %d", rc, count.Load())
			}
		})
	}
}

func TestScanLocalModuleInference(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "go.mod")
	writeUpstreamInput(t, lock, []byte("module example.com/app\n\ngo 1.23\n\nrequire github.com/acme/leaf/v2 v2.1.0\n"))
	count := stubUpstreams(t, nil)
	output := filepath.Join(t.TempDir(), "out.json")
	for _, flags := range [][]string{nil, {"--allow-network=false"}, {"--network", "deny"}, {"--allow-network"}, {"--network", "allow", "--enrich"}} {
		args := []string{lock, "--format", "ravel-json", "--output", output}
		if rc := runScan(append(args, flags...)); rc != 0 {
			t.Fatalf("%v: exit %d", flags, rc)
		}
		doc, err := readRavelDocument(output)
		if err != nil || len(doc.Development) != 1 || doc.Development[0].SafeURL != "https://github.com/acme/leaf" || doc.Development[0].Status != "inferred_from_module_path" || count.Load() != 0 {
			t.Fatalf("%v: %v, %d requests, %+v", flags, err, count.Load(), doc.Development)
		}
	}
}

func TestNetworkAccessCompatibility(t *testing.T) {
	for _, tt := range []struct {
		args     []string
		allowed  bool
		requests int
	}{
		{nil, false, 0},
		{[]string{"--network", "allow"}, true, 0},
		{[]string{"--network", "allow", "--enrich"}, true, 1000},
		{[]string{"--allow-network"}, true, 1000},
		{[]string{"--allow-network", "--max-requests", "2"}, true, 2},
		{[]string{"--allow-network", "--max-requests", "0"}, true, 0},
	} {
		fs := flag.NewFlagSet("scan", flag.ContinueOnError)
		opts := documentFlags(fs, "scan")
		read := opts.networkFlags(fs)
		if err := fs.Parse(tt.args); err != nil {
			t.Fatal(err)
		}
		access, err := read()
		if err != nil || access.allowed != tt.allowed || opts.upstreamRequests != tt.requests {
			t.Errorf("%v: access %+v requests %d error %v", tt.args, access, opts.upstreamRequests, err)
		}
	}
}

func TestMergedScanKeepsUnresolvedSources(t *testing.T) {
	root := t.TempDir()
	const unresolved = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"leaf":"1.2.3"}},"node_modules/leaf":{"version":"1.2.3","resolved":"registry.npmjs.org"}}}`
	const absent = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"plain":"1.2.3"}},"node_modules/plain":{"version":"1.2.3"}}}`
	for name, data := range map[string]string{"one": unresolved, "two": absent, "three": strings.ReplaceAll(absent, "plain", "leaf")} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		writeUpstreamInput(t, filepath.Join(dir, "package-lock.json"), []byte(data))
	}
	count := stubUpstreams(t, map[string]string{
		"https://registry.npmjs.org/plain/1.2.3": `{"name":"plain","version":"1.2.3","repository":"https://github.com/acme/plain"}`,
	})
	out := filepath.Join(t.TempDir(), "scan.json")
	for _, online := range []bool{true, false} {
		args := []string{root, "--all", "--recursive", "--format", "ravel-json", "--output", out}
		if online {
			args = append(args, "--allow-network")
		}
		if rc := runScan(args); rc != 0 {
			t.Fatal(rc)
		}
		if !online {
			if rc := runEnrich([]string{out, "--allow-network", "--ecosystem", "all", "--output", out + ".json"}); rc != 0 {
				t.Fatal(rc)
			}
			out += ".json"
		}
		doc, err := readRavelDocument(out)
		if err != nil || len(doc.Development) != 1 || doc.Development[0].SafeURL != "https://github.com/acme/plain" || count.Swap(0) != 1 {
			t.Fatalf("online=%v: %v, development=%+v, issues=%+v", online, err, doc.Development, doc.Coverage.Issues)
		}
	}
}
