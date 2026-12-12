package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/vuln"
)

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
	args := []string{"--input", sbom, "--network", "allow", "--output", dst, "--format", "json", "--cache-dir", dir}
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
	if code := runVuln(append(args, "--cve-list", corpus, "--save-snapshot", snap, "--strict", "--fail-on", "high")); code != 3 {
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
	if code := runVuln(append(args, "--cve-list", corpus, "--fail-on", "high")); code != 0 {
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
	if code := runVuln(append(args, "--cve-list", corpus)); code != 0 {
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
	if code := runVuln([]string{lock, "--sources", "repository", "--cache-dir", dir, "--output", out}); code != 1 {
		t.Fatalf("offline with no sources = %d", code)
	}
	if code := runVuln([]string{lock, "--output", lock}); code != 2 {
		t.Fatalf("input/output collision = %d", code)
	}
}
