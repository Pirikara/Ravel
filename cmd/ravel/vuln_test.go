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
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/vuln"
)

// Field excerpts from pallets/flask/GHSA-m2qf-hxjv-5gpq and CVE List V5
// b9f59901f4c44ff58bbae2aa1c40a5a1439f2f26. The CVE has no PyPI coordinate.
func TestVulnFlaskBackport(t *testing.T) {
	fixtures := filepath.Join("..", "..", "testdata", "advisories", "flask")
	record := filepath.Join(fixtures, "CVE-2023-30861.json")
	advisories, err := os.ReadFile(filepath.Join(fixtures, "repository.json"))
	if err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport
	t.Setenv("RAVEL_GITHUB_TOKEN", "")
	t.Cleanup(func() { http.DefaultTransport = transport })
	http.DefaultTransport = advisoryTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" || r.URL.Path != "/repos/pallets/flask/security-advisories" {
			t.Fatalf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(advisories))}, nil
	})
	dir := t.TempDir()
	unmatched := filepath.Join(dir, "CVE-2023-30861.json")
	raw, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unmatched, bytes.ReplaceAll(raw, []byte(`"product": "flask"`), []byte(`"product": "sibling"`)), 0600); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(dir, "sbom.json")
	output := filepath.Join(dir, "report.json")
	snapshot := filepath.Join(dir, "snapshot.json")
	doc := model.Document{SchemaVersion: "0.1"}
	for _, v := range []string{"2.2.4", "2.2.5", "2.3.1", "2.3.2", "3.0.0"} {
		doc.Components = append(doc.Components, model.Component{ID: v, Name: "Flask", Version: v, Kind: "package", PURL: "pkg:pypi/flask@" + v})
		doc.Development = append(doc.Development, model.Development{Occurrence: v, SafeURL: "https://github.com/pallets/flask", Status: "declared"})
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, b, 0600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--input", input, "--format", "json", "--output", output, "--cache-dir", dir, "--strict", "--sources", "repository,cve"}
	if got := runVuln(append(base, "--network", "allow", "--cve-list", record, "--save-snapshot", snapshot)); got != 0 {
		t.Fatalf("collecting source snapshot: strict exit = %d", got)
	}
	for _, tc := range []struct {
		name              string
		args              []string
		gap               string
		unmatchedProducts int
		wantIssues        int
	}{
		{"both", []string{"--cve-list", record}, "affected", 0, 0},
		{"offline replay", []string{"--snapshot", snapshot}, "affected", 0, 0},
		{"repository only", []string{"--sources", "repository"}, "needs_review", 0, 1},
		{"CVE names a sibling", []string{"--cve-list", unmatched}, "needs_review", 5, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantExit := 0
			if tc.wantIssues > 0 {
				wantExit = 3
			}
			if got := runVuln(append(base, tc.args...)); got != wantExit {
				t.Fatalf("strict exit = %d", got)
			}
			b, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var report vuln.Report
			if err = json.Unmarshal(b, &report); err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, f := range report.Findings {
				if f.ID != "CVE-2023-30861" {
					t.Fatal(f)
				}
				got[f.Version] = f.Status
				if f.Version == "2.3.1" && tc.gap == "affected" {
					evidence := map[string]string{}
					for _, e := range f.Evidence {
						evidence[e.Source] = e.Status
					}
					if evidence["cvelistV5"] != "affected" || evidence["github-repository"] != "needs_review" {
						t.Fatalf("range evidence: %v", evidence)
					}
				}
			}
			want := map[string]string{"2.2.4": "affected", "2.3.1": tc.gap}
			unmatchedCount := 0
			for _, issue := range report.Issues {
				if issue.Source == "CVE-2023-30861" && strings.Contains(issue.Reason, "no matching CVE List product") {
					unmatchedCount++
				}
			}
			if !reflect.DeepEqual(got, want) || report.Partial != (tc.wantIssues > 0) || unmatchedCount != tc.unmatchedProducts || len(report.Issues) != tc.wantIssues {
				t.Fatalf("findings %v, issues %v", got, report.Issues)
			}
		})
	}
}

type advisoryTransport func(*http.Request) (*http.Response, error)

func (f advisoryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVulnRepositoryLifecycle(t *testing.T) {
	dir := t.TempDir()
	writeFile := func(name, data string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sbom := writeFile("inventory.json", `{"schemaVersion":"0.1","components":[
 {"kind":"package","id":"lib","name":"demo","version":"1.5.0","purl":"pkg:npm/demo@1.5.0","evidence":[{"inputPath":"app/package-lock.json"}]},
 {"kind":"package","id":"fixed","name":"demo","version":"2.0.0","purl":"pkg:npm/demo@2.0.0"},
 {"kind":"package","id":"sibling","name":"sibling","version":"1.5.0","purl":"pkg:npm/sibling@1.5.0"},
 {"kind":"package","id":"private","name":"demo","version":"1.5.0","purl":"pkg:npm/demo@1.5.0?repository_url=https%3A%2F%2Finternal.example"}
 ],"development":[
 {"occurrence":"lib","safeUrl":"https://github.com/example/mono.git","status":"declared"},
 {"occurrence":"sibling","safeUrl":"https://github.com/example/mono","status":"declared"},
 {"occurrence":"fixed","safeUrl":"https://github.com/example/mono","status":"declared"},
 {"occurrence":"private","safeUrl":"https://github.com/example/mono","status":"declared"}]}`)
	const id = "CVE-2099-12345"
	const ghsa = "GHSA-aaaa-bbbb-cccc"
	corpus := writeFile(id+".json", `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-12345","state":"PUBLISHED"},"containers":{"cna":{"providerMetadata":{"orgId":"example"},"affected":[{"packageURL":"pkg:npm/demo","defaultStatus":"unaffected","versions":[{"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected"}]}]}}}`)
	dst := filepath.Join(dir, "report.json")
	snap := filepath.Join(dir, "snapshot.json")
	t.Setenv("RAVEL_GITHUB_TOKEN", "")
	var alias, withdrawn string
	calls := 0
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	http.DefaultTransport = advisoryTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.github.com" || req.URL.Path != "/repos/example/mono/security-advisories" || req.URL.Query().Get("state") != "published" {
			t.Fatalf("unexpected request %s", req.URL)
		}
		calls++
		body := fmt.Sprintf(`[{"state":"published","ghsa_id":%q,"cve_id":%q,"severity":"high","published_at":"2099-01-01","withdrawn_at":%q,"vulnerabilities":[{"package":{"ecosystem":"npm","name":"demo"},"vulnerable_version_range":">= 1.0.0, < 2.0.0","patched_versions":"2.0.0"}]}]`, ghsa, alias, withdrawn)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	args := []string{"--input", sbom, "--output", dst, "--format", "json", "--cache-dir", dir}
	read := func() vuln.Report {
		t.Helper()
		b, e := os.ReadFile(dst)
		if e != nil {
			t.Fatal(e)
		}
		var r vuln.Report
		if e = json.Unmarshal(b, &r); e != nil {
			t.Fatal(e)
		}
		return r
	}
	if code := runVuln(append(args, "--sources", "repository", "--fail-on", "high")); code != 4 {
		t.Fatal(code)
	}
	r := read()
	if calls != 1 || len(r.Findings) != 2 || r.Findings[0].ID != ghsa || r.Findings[0].Component != "lib" || len(r.Findings[0].Upstreams) != 1 || r.Findings[0].Upstreams[0].Status != "declared" || r.Findings[1].Status != "needs_review" {
		t.Fatalf("%+v", r)
	}
	alias = id
	if code := runVuln(append(args, "--sources", "repository,cve", "--cve-list", corpus, "--save-snapshot", snap, "--strict", "--fail-on", "high")); code != 3 {
		t.Fatal(code)
	}
	r = read()
	if !r.ThresholdMet || len(r.Findings) != 2 || r.Findings[0].ID != id || len(r.Findings[0].Evidence) != 2 {
		t.Fatalf("%+v", r)
	}
	before, _ := os.ReadFile(dst)
	if code := runVuln([]string{"--input", sbom, "--snapshot", snap, "--output", dst, "--format", "json", "--fail-on", "high"}); code != 4 {
		t.Fatal(code)
	}
	after, _ := os.ReadFile(dst)
	if string(before) != string(after) || calls != 2 {
		t.Fatal("snapshot replay differs or used the network")
	}
	// A correction that explicitly excludes this release conflicts with the
	// repository advisory. Keep both publisher assertions and clear the CI gate.
	raw, err := os.ReadFile(corpus)
	if err != nil {
		t.Fatal(err)
	}
	correction := strings.ReplaceAll(string(raw), `"status":"affected"`, `"status":"unaffected"`)
	if err := os.WriteFile(corpus, []byte(correction), 0600); err != nil {
		t.Fatal(err)
	}
	if code := runVuln(append(args, "--sources", "repository,cve", "--cve-list", corpus, "--fail-on", "high")); code != 0 {
		t.Fatal(code)
	}
	r = read()
	if len(r.Findings) != 2 || r.Findings[0].Status != "conflicting" || !r.Partial || r.ThresholdMet {
		t.Fatalf("conflict lost: %+v", r)
	}
	if err := os.WriteFile(corpus, raw, 0600); err != nil {
		t.Fatal(err)
	}
	withdrawn = "2099-02-01"
	if code := runVuln(append(args, "--sources", "repository,cve", "--cve-list", corpus)); code != 0 {
		t.Fatal(code)
	}
	r = read()
	if len(r.Findings) != 2 || len(r.Findings[0].Evidence) != 1 || r.Findings[0].Evidence[0].Source != "cvelistV5" {
		t.Fatalf("%+v", r)
	}
}

func TestVulnLocalInputsAndFailureCoverage(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "result.json")
	lock := filepath.Join("..", "..", "testdata", "fixtures", "npm-generated-12", "package-lock.json")
	path := filepath.Join(dir, "CVE-2099-12345.json")
	fixture := `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-12345","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"collectionURL":"https://registry.npmjs.org","packageName":"is-number","versions":[{"version":"7.0.0","status":"affected"}]}]}}}`
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{lock, filepath.Dir(lock)} {
		args := []string{input, "--cve-list", path, "--sources", "cve", "--cache-dir", dir, "--format", "json", "--output", out}
		if code := runVuln(args); code != 0 {
			t.Fatal(code)
		}
		b, e := os.ReadFile(out)
		if e != nil || !strings.Contains(string(b), `"status": "affected"`) {
			t.Fatal(string(b), e)
		}
	}
	if code := runVuln([]string{lock, "--network", "deny", "--sources", "repository", "--cache-dir", dir, "--output", out}); code != 1 {
		t.Fatalf("offline with no sources = %d", code)
	}
	if code := runVuln([]string{lock, "--output", lock}); code != 2 {
		t.Fatalf("input/output collision = %d", code)
	}
}

func TestVulnDefaultRefreshFailureAndOfflineModes(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "sbom.json")
	output := filepath.Join(dir, "report.json")
	snapshot := filepath.Join(dir, "partial.snapshot.json")
	const inventory = `{"schemaVersion":"0.1","components":[{"id":"lib","kind":"package","name":"demo","version":"1.0.0","purl":"pkg:npm/demo@1.0.0"}],"development":[{"occurrence":"lib","safeUrl":"https://github.com/example/demo","status":"declared"}]}`
	if err := os.WriteFile(input, []byte(inventory), 0600); err != nil {
		t.Fatal(err)
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	t.Setenv("RAVEL_GITHUB_TOKEN", "")
	outage := false
	calls := 0
	http.DefaultTransport = advisoryTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "api.github.com" || r.URL.Path != "/repos/example/demo/security-advisories" {
			return nil, fmt.Errorf("unexpected URL %s", r.URL)
		}
		if outage {
			return nil, fmt.Errorf("source unavailable")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","state":"published","published_at":"2025-01-01T00:00:00Z","severity":"high","vulnerabilities":[{"package":{"ecosystem":"npm","name":"demo"},"vulnerable_version_range":"<2.0.0"}]}]`))}, nil
	})
	run := func(code int, flags ...string) vuln.Report {
		t.Helper()
		args := []string{"--input", input, "--cache-dir", dir, "--format", "json", "--output", output}
		if got := runVuln(append(args, flags...)); got != code {
			t.Fatalf("%v: exit %d, want %d", flags, got, code)
		}
		data, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		var r vuln.Report
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := run(0, "--sources", "repository")
	checked := first.Repositories["example/demo"]
	if checked == "" || len(first.RefreshFailures) != 0 || len(first.Findings) != 1 || first.Findings[0].Status != "affected" {
		t.Fatalf("first scan: %+v", first)
	}
	outage = true
	stale := run(3, "--sources", "repository", "--save-snapshot", snapshot)
	const key = "github:example/demo"
	if !stale.Partial || stale.RefreshFailures[key] != checked || len(stale.Findings) != 1 || stale.Findings[0].Status != "needs_review" || !strings.Contains(vuln.Text(stale), checked) {
		t.Fatalf("failed refresh: %+v", stale)
	}
	replay := run(3, "--snapshot", snapshot)
	if !reflect.DeepEqual(stale, replay) {
		t.Fatal("failed refresh changed on replay")
	}
	offline := run(0, "--network", "deny", "--sources", "repository")
	if len(offline.RefreshFailures) != 0 || offline.Repositories["example/demo"] != checked || len(offline.Findings) != 1 || offline.Findings[0].Status != "affected" || calls != 2 {
		t.Fatalf("offline or replay used network or lost cache: calls=%d report=%+v", calls, offline)
	}
	if code := runVuln([]string{"--input", input, "--snapshot", snapshot, "--network", "allow"}); code != 2 || calls != 2 {
		t.Fatal("explicit online replay must be rejected before network access")
	}
	cold := run(1, "--sources", "repository", "--cache-dir", t.TempDir())
	if last, ok := cold.RefreshFailures[key]; !ok || last != "" {
		t.Fatalf("cold cache refresh: %+v", cold)
	}
	local := filepath.Join(dir, "CVE-2099-12345.json")
	const record = `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-12345","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"packageURL":"pkg:npm/demo","versions":[{"version":"1.0.0","status":"affected"}]}],"metrics":[{"cvssV3_1":{"baseSeverity":"HIGH"}}]}}}`
	if err := os.WriteFile(local, []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	mixed := run(3, "--sources", "repository,cve", "--cve-list", local, "--fail-on", "high")
	if !mixed.Partial || !mixed.ThresholdMet || len(mixed.Findings) != 2 || mixed.RefreshFailures[key] != checked {
		t.Fatalf("healthy source and failed refresh: %+v", mixed)
	}
}
