package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/vuln"
)

// Release notes supply the affected/fixed controls. Repository Advisory and
// CVE List V5 (b9f59901f4c44ff58bbae2aa1c40a5a1439f2f26) supply the input.
// Keep disputes in the frozen source records distinct from the release labels.
func TestVulnPublishedReleaseBoundaries(t *testing.T) {
	dir := t.TempDir()
	corpus := filepath.Join(dir, "cves")
	if err := os.Mkdir(corpus, 0700); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "advisories", "release-boundaries", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatal("missing release boundary fixtures", err)
	}
	inventory := model.Document{SchemaVersion: "0.1"}
	lists := map[string][]json.RawMessage{}
	want := map[string]string{}
	for _, path := range files {
		var sample struct {
			Package, Ecosystem, Repository, AdvisoryID string
			Affected, Fixed, ConflictingInSnapshot     []string
			RepositoryRecord, CVERecord                json.RawMessage
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &sample); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(corpus, sample.AdvisoryID+".json"), sample.CVERecord, 0600); err != nil {
			t.Fatal(err)
		}
		endpoint := "/repos/" + sample.Repository + "/security-advisories"
		lists[endpoint] = append(lists[endpoint], sample.RepositoryRecord)
		for _, v := range slices.Concat(sample.Affected, sample.Fixed) {
			id := sample.Package + "@" + v
			inventory.Components = append(inventory.Components, model.Component{ID: id, Name: sample.Package, Kind: "package", Version: v, PURL: "pkg:" + sample.Ecosystem + "/" + id})
			inventory.Development = append(inventory.Development, model.Development{Occurrence: id, SafeURL: "https://github.com/" + sample.Repository, Status: "declared"})
			key := id + "/" + sample.AdvisoryID
			switch {
			case slices.Contains(sample.ConflictingInSnapshot, v):
				want[key] = "conflicting"
			case slices.Contains(sample.Affected, v):
				want[key] = "affected"
			}
		}
	}
	t.Setenv("RAVEL_GITHUB_TOKEN", "")
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	http.DefaultTransport = advisoryTransport(func(r *http.Request) (*http.Response, error) {
		records, ok := lists[r.URL.Path]
		if r.URL.Host != "api.github.com" || !ok {
			t.Fatalf("unexpected request %s", r.URL)
		}
		b, err := json.Marshal(records)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b))}, nil
	})
	sbom, output := filepath.Join(dir, "inventory.json"), filepath.Join(dir, "report.json")
	b, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sbom, b, 0600); err != nil {
		t.Fatal(err)
	}
	if code := runVuln([]string{"--input", sbom, "--cve-list", corpus, "--sources", "repository,cve", "--cache-dir", dir, "--network", "allow", "--format", "json", "--output", output}); code != 0 {
		t.Fatalf("scan exit %d", code)
	}
	b, err = os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var report vuln.Report
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range report.Findings {
		got[f.Component+"/"+f.ID] = f.Status
	}
	if report.Packages != len(inventory.Components) || !reflect.DeepEqual(got, want) {
		t.Errorf("assessed %d of %d occurrences\ngot %v\nwant %v", report.Packages, len(inventory.Components), got, want)
	}
}
