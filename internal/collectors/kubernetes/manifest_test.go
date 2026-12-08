package kubernetes

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

func fixture(name string) string {
	return filepath.Join("..", "..", "..", "testdata", "kubernetes", name)
}

func TestRenderedManifestInventory(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		workloads, containers int
	}{
		{"workloads.yaml", 2, 4}, {"builtins.json", 8, 8}, {"typed-list.yaml", 1, 2}, {"config-only.yaml", 0, 0}, {"empty-list.json", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Read(fixture(tc.name), false)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, w := range p.workloads {
				count += len(w.containers)
			}
			if len(p.workloads) != tc.workloads || count != tc.containers {
				t.Fatalf("workloads=%d containers=%d", len(p.workloads), count)
			}
			for _, w := range p.workloads {
				for _, c := range w.containers {
					if c.evidence.InputDigest == "" || c.evidence.Line == 0 || !strings.HasSuffix(c.evidence.Pointer, "/image") {
						t.Fatalf("missing evidence: %#v", c)
					}
					if strings.Contains(c.image, "not-an-image") {
						t.Fatal("non-container string was cataloged")
					}
				}
			}
		})
	}
}

func TestMalformedInputsDoNotBecomeEmptyInventory(t *testing.T) {
	for _, name := range []string{"unrendered.yaml", "duplicate-key.yaml", "missing-image.yaml", "truncated.yaml", "empty.yaml", "alias.yaml"} {
		t.Run(name, func(t *testing.T) {
			if _, err := Read(fixture(name), false); err == nil {
				t.Fatal("invalid input was accepted")
			}
		})
	}
	p, err := Read(fixture("custom-resource.yaml"), false)
	if err != nil || len(p.workloads) != 0 || len(p.issues) != 1 || p.issues[0].Code != "kubernetes_resource_unhandled" {
		t.Fatalf("unhandled resource lost: %#v %v", p, err)
	}
}

func TestManifestDirectoriesAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	data, err := os.ReadFile(fixture("workloads.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "workloads.yaml"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nested", "duplicate.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, true); err == nil || !strings.Contains(err.Error(), "duplicate Kubernetes resource") {
		t.Fatalf("duplicate resource accepted: %v", err)
	}
	if _, err := Read(dir, true, filepath.Join(dir, "nested", "duplicate.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fixture("workloads.yaml"), filepath.Join(dir, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, false); err == nil {
		t.Fatal("manifest directory followed a symlink")
	}
}

func TestCollectionReusesImagesAndIsolatesOccurrences(t *testing.T) {
	p, err := Read(fixture("workloads.yaml"), false)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	scan := func(reference, platform string) (model.Document, error) {
		calls++
		input := common.NewDocument("registry.example.invalid/core@sha256:"+strings.Repeat("a", 64), "core", "oci", nil)
		if strings.Contains(reference, "web") {
			input.Source = "registry.example.invalid/web@sha256:" + strings.Repeat("b", 64)
		}
		e := model.Evidence{Collector: "test-installed", Method: "installed-metadata", InputPath: "image!/metadata", InputDigest: "sha256:" + strings.Repeat("c", 64)}
		input.Components = []model.Component{{ID: "same", Kind: "package", Name: "same-name", Version: "1", Evidence: []model.Evidence{e}}}
		input.Edges = []model.Edge{{From: "root", To: "same", Kind: "installed", Evidence: e}}
		input.Origins = []model.Origin{{Occurrence: "same", Kind: "declared_registry", SafeURL: "https://registry.example.invalid", Status: "declared", Evidence: e}}
		common.Finalize(&input)
		return input, nil
	}
	doc, err := collect(p, "linux/amd64", scan)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("same image scanned repeatedly: %d", calls)
	}
	workloads, containers, images, packages := 0, 0, 0, 0
	ids := map[string]bool{"root": true}
	for _, c := range doc.Components {
		if ids[c.ID] {
			t.Fatalf("duplicate ID: %s", c.ID)
		}
		ids[c.ID] = true
		if c.Kubernetes != nil {
			if c.Kubernetes.Container == "" {
				workloads++
			} else {
				containers++
			}
		}
		if c.Image != nil {
			images++
			if !strings.Contains(c.Image.Reference, "@sha256:") {
				t.Fatal("mutable image identity")
			}
		}
		if c.Kind == "package" {
			packages++
		}
	}
	if workloads != 2 || containers != 4 || images != 2 || packages != 2 {
		t.Fatalf("inventory lost scope: %d/%d/%d/%d", workloads, containers, images, packages)
	}
	for _, e := range doc.Edges {
		if !ids[e.From] || !ids[e.To] {
			t.Fatalf("dangling edge: %#v", e)
		}
	}
	for _, o := range doc.Origins {
		if !ids[o.Occurrence] {
			t.Fatal("origin lost image scope")
		}
	}
	if doc.Coverage.GraphState != "complete_for_scope" || len(doc.Coverage.Inputs) != 2 {
		t.Fatalf("coverage: %#v", doc.Coverage)
	}
	if _, err := collect(p, "", scan); err == nil {
		t.Fatal("implicit platform accepted")
	}
	if _, err := collect(p, "linux/amd64", func(string, string) (model.Document, error) {
		return model.Document{}, errors.New("registry unavailable")
	}); err == nil {
		t.Fatal("image failure was swallowed")
	}
}

func TestManifestRecordOrderDoesNotChangeIdentity(t *testing.T) {
	data, err := os.ReadFile(fixture("builtins.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tree map[string]any
	if err := json.Unmarshal(data, &tree); err != nil {
		t.Fatal(err)
	}
	items := tree["items"].([]any)
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	reordered, _ := json.Marshal(tree)
	a, b := Plan{seen: map[string]bool{}}, Plan{seen: map[string]bool{}}
	if err := a.readStream("input", data); err != nil {
		t.Fatal(err)
	}
	if err := b.readStream("input", reordered); err != nil {
		t.Fatal(err)
	}
	identities := func(p Plan) map[model.KubernetesIdentity]string {
		out := map[model.KubernetesIdentity]string{}
		for _, w := range p.workloads {
			out[w.identity] = w.containers[0].image
		}
		return out
	}
	if !reflect.DeepEqual(identities(a), identities(b)) {
		t.Fatal("input order changed declaration meaning")
	}
}

func TestImageLimitAndUnknownResourceCoverage(t *testing.T) {
	dir := t.TempDir()
	var data strings.Builder
	data.WriteString("apiVersion: v1\nkind: Pod\nmetadata: {name: many-images}\nspec:\n  containers:\n")
	for i := 0; i <= MaxImages; i++ {
		fmt.Fprintf(&data, "    - {name: c%d, image: 'registry.example.invalid/image-%d:1'}\n", i, i)
	}
	path := filepath.Join(dir, "rendered.yaml")
	if err := os.WriteFile(path, []byte(data.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path, false); err == nil || !strings.Contains(err.Error(), "too many distinct declared images") {
		t.Fatalf("image limit not checked during input validation: %v", err)
	}
	p, err := Read(fixture("custom-resource.yaml"), false)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collect(p, "linux/amd64", func(string, string) (model.Document, error) {
		t.Fatal("unhandled resource triggered an image fetch")
		return model.Document{}, nil
	})
	if err != nil || doc.Coverage.GraphState != "partial" || doc.Coverage.OriginState != "partial" {
		t.Fatalf("unhandled inventory reported complete: %#v %v", doc.Coverage, err)
	}
	p, err = Read(fixture("config-only.yaml"), false)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = collect(p, "linux/amd64", nil)
	if err != nil || !reflect.DeepEqual(doc.Metadata.Lifecycles, []string{"design"}) || len(doc.Metadata.Evidence) != 1 || doc.Metadata.Evidence[0].InputDigest == "" {
		t.Fatalf("empty declaration lost lifecycle or input snapshot: %#v %v", doc.Metadata, err)
	}
}
