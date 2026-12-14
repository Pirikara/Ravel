package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/vuln"
)

// The response records are field excerpts from the named OSV records. Release
// boundaries come from Django's September 2024 releases and node-semver's
// v5.7.2, v6.3.1 and v7.5.2 releases, independently of those records.
func TestVulnOSVReleaseBoundaries(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "inventory.json")
	output := filepath.Join(dir, "report.json")
	snapshot := filepath.Join(dir, "snapshot.json")
	samples := []struct {
		name, eco, id     string
		versions, records []string
	}{
		{"django", "pypi", "CVE-2024-45230", []string{"4.2.15", "4.2.16", "5.0.8", "5.0.9", "5.1", "5.1.1"}, []string{"PYSEC-2024-102", "GHSA-5hgc-2vfp-mqvc"}},
		{"semver", "npm", "CVE-2022-25883", []string{"5.7.1", "5.7.2", "6.3.0", "6.3.1", "7.5.1", "7.5.2"}, []string{"GHSA-c2qf-rxjj-qqgw"}},
	}
	doc := model.Document{SchemaVersion: "0.1"}
	responses := map[string][]json.RawMessage{}
	wantFix := map[string]string{}
	wantIDs := map[string]string{}
	for _, s := range samples {
		var records []json.RawMessage
		for _, id := range s.records {
			raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "advisories", "osv", id+".json"))
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, raw)
		}
		for i, v := range s.versions {
			id := s.name + "@" + v
			doc.Components = append(doc.Components, model.Component{ID: id, Kind: "package", Name: s.name, Version: v, PURL: "pkg:" + s.eco + "/" + id})
			responses[id] = nil
			if i%2 == 0 {
				responses[id] = records
				wantFix[id] = s.versions[i+1]
				wantIDs[id] = s.id
			}
		}
	}
	another := doc.Components[0]
	another.ID = "second copy"
	doc.Components = append(doc.Components, another)
	wantFix[another.ID] = "4.2.16"
	wantIDs[another.ID] = "CVE-2024-45230"
	private := another
	private.ID = "private copy"
	private.PURL += "?repository_url=https%3A%2F%2Fprivate.example"
	doc.Components = append(doc.Components, private)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(input, b, 0600); err != nil {
		t.Fatal(err)
	}

	calls := map[string]int{}
	var mu sync.Mutex
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = advisoryTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.osv.dev/v1/query" || r.Method != "POST" || r.Header.Get("Authorization") != "" {
			return nil, fmt.Errorf("unexpected request to %s", r.URL)
		}
		var q struct {
			Package struct{ Name, Ecosystem string }
			Version string
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return nil, err
		}
		id := q.Package.Name + "@" + q.Version
		records, ok := responses[id]
		if !ok || q.Package.Ecosystem != map[string]string{"django": "PyPI", "semver": "npm"}[q.Package.Name] {
			return nil, fmt.Errorf("unexpected OSV coordinate %v", q)
		}
		mu.Lock()
		calls[id]++
		mu.Unlock()
		data, err := json.Marshal(struct {
			Vulns []json.RawMessage `json:"vulns,omitempty"`
		}{records})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, err
	})
	base := []string{"--input", input, "--format", "json", "--output", output, "--cache-dir", dir, "--fail-on", "high"}
	if code := runVuln(append(slices.Clone(base), "--sources", "osv", "--network", "allow", "--save-snapshot", snapshot)); code != 4 {
		t.Fatalf("online exit %d", code)
	}
	online, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var report vuln.Report
	if err = json.Unmarshal(online, &report); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 12 || len(report.OSVCheckedAt) != 12 || !reflect.DeepEqual(report.Sources, []string{"osv"}) || !report.Partial || !report.ThresholdMet || len(report.Findings) != len(wantIDs) {
		t.Fatalf("queries %v, checked %d, findings %d, issues %v", calls, len(report.OSVCheckedAt), len(report.Findings), report.Issues)
	}
	for id, count := range calls {
		if count != 1 {
			t.Errorf("%s queried %d times", id, count)
		}
	}
	for _, f := range report.Findings {
		if f.Status != "affected" || f.ID != wantIDs[f.Component] {
			t.Fatalf("unexpected finding %s/%s %s", f.Component, f.ID, f.Status)
		}
		delete(wantIDs, f.Component)
		wantRecords := 1
		if f.Name == "django" {
			wantRecords = 2
		}
		if len(f.Evidence) != wantRecords {
			t.Fatalf("%s has %d evidence records", f.Component, len(f.Evidence))
		}
		for _, ev := range f.Evidence {
			if ev.Source != "osv" || len(ev.SourceURLs) != 1 || !strings.Contains(ev.SourceURLs[0], ev.ID) || ev.Fixed != wantFix[f.Component] || len(ev.OSVRanges) == 0 || ev.Updated == "" || ev.Digest == "" {
				t.Errorf("evidence for %s: %+v", f.Component, ev)
			}
		}
	}
	if len(wantIDs) != 0 {
		t.Fatal("missing", wantIDs)
	}
	http.DefaultTransport = advisoryTransport(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("OSV unavailable")
	})
	if code := runVuln(append(slices.Clone(base), "--sources", "osv")); code != 3 {
		t.Fatalf("OSV refresh failure exit %d", code)
	}
	staleBytes, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var stale vuln.Report
	if err := json.Unmarshal(staleBytes, &stale); err != nil || len(stale.RefreshFailures) != len(report.OSVCheckedAt) || !stale.Partial || stale.ThresholdMet {
		t.Fatalf("stale OSV report: %+v, %v", stale, err)
	}
	for key, checked := range report.OSVCheckedAt {
		if stale.RefreshFailures["osv:"+key] != checked {
			t.Errorf("missing last successful check for %s", key)
		}
	}
	http.DefaultTransport = advisoryTransport(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected network during replay: %s", r.URL)
		return nil, fmt.Errorf("offline")
	})
	for _, args := range [][]string{{"--sources", "osv", "--network", "deny"}, {"--snapshot", snapshot}} {
		if code := runVuln(append(slices.Clone(base), args...)); code != 4 {
			t.Fatalf("%v exit %d", args, code)
		}
		replay, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(replay, online) {
			t.Fatalf("%v did not reproduce online report: %v", args, err)
		}
	}
}

func TestVulnDefaultSourcesRetainDisagreement(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const cve = "CVE-2099-12345"
	input := write("inventory.json", `{"schemaVersion":"0.1","components":[{"id":"dep","kind":"package","name":"demo","version":"1.2.0","purl":"pkg:npm/demo@1.2.0"}],"development":[{"occurrence":"dep","safeUrl":"https://github.com/example/demo","status":"declared"}]}`)
	corpus := write(cve+".json", `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-12345","state":"PUBLISHED"},"containers":{"cna":{"providerMetadata":{"orgId":"example"},"affected":[{"packageURL":"pkg:npm/demo","defaultStatus":"unaffected","versions":[{"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected"}]}]}}}`)
	t.Setenv("RAVEL_GITHUB_TOKEN", "")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = advisoryTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Host + r.URL.Path {
		case "api.github.com/repos/example/demo/security-advisories":
			body = `[{"state":"published","published_at":"2099-01-01T00:00:00Z","ghsa_id":"GHSA-aaaa-bbbb-cccc","severity":"high","vulnerabilities":[{"package":{"ecosystem":"npm","name":"demo"},"vulnerable_version_range":"< 1.2.0","patched_versions":"1.2.0"}]}]`
		case "api.osv.dev/v1/query":
			body = `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2099-12345"],"modified":"2099-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"demo"}}]}]}`
		default:
			return nil, fmt.Errorf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	output := filepath.Join(dir, "report.json")
	code := runVuln([]string{"--input", input, "--network", "allow", "--cve-list", corpus, "--cache-dir", dir, "--format", "json", "--output", output, "--fail-on", "low", "--strict"})
	if code != 3 {
		t.Fatalf("default source conflict exit %d", code)
	}
	b, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var r vuln.Report
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Sources, []string{"github-repository", "cvelistV5", "osv"}) || len(r.Findings) != 1 || r.Findings[0].ID != cve || r.Findings[0].Status != "conflicting" || len(r.Findings[0].Evidence) != 3 || r.ThresholdMet {
		t.Fatalf("unexpected report: %s", b)
	}
}
