package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
)

type upstreamTransport func(*http.Request) (*http.Response, error)

func (f upstreamTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stubUpstreams(t *testing.T, responses map[string]string) *atomic.Int32 {
	t.Helper()
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	var requests atomic.Int32
	http.DefaultTransport = upstreamTransport(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		body, ok := responses[req.URL.String()]
		if !ok || req.Method != "GET" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL)
			return nil, fmt.Errorf("unexpected metadata request")
		}
		code := http.StatusOK
		if body == "" {
			code = http.StatusNotFound
		}
		return &http.Response{Request: req, StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return &requests
}

func writeUpstreamInput(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

const nugetResponse = `<package><metadata><id>Leaf</id><version>1.2.3</version><repository type="git" url="https://github.com/acme/nuget"/></metadata></package>`
const nugetEndpoint = "https://api.nuget.org/v3-flatcontainer/leaf/1.2.3/leaf.nuspec"

// Keep provider responses and the expected repositories independent of the
// production URL builders. Every provider also returns a valid but unrelated
// release (or a different package UUID for Julia) in the negative round.
func TestUpstreamRepositoryBenchmark(t *testing.T) {
	type example struct{ id, purl, endpoint, body, repository, directory string }
	registries := map[string]string{
		"npm": "https://registry.npmjs.org", "pypi": "https://pypi.org/simple", "rubygems": "https://rubygems.org",
		"go": "https://proxy.golang.org", "cargo": "https://index.crates.io", "maven": "https://repo.maven.apache.org/maven2",
		"nuget": "https://api.nuget.org/v3/index.json", "composer": "https://repo.packagist.org", "pub": "https://pub.dev",
		"hex": "https://repo.hex.pm", "julia": "https://github.com/JuliaRegistries/General", "hackage": "https://hackage.haskell.org",
		"cran": "https://cran.r-project.org", "cocoapods": "https://cdn.cocoapods.org",
	}
	cases := []example{
		{"npm", "npm/leaf@1.2.3", "https://registry.npmjs.org/leaf/1.2.3", `{"name":"leaf","version":"1.2.3","repository":{"url":"https://github.com/acme/npm"},"bugs":{"url":"https://github.com/other/issues"}}`, "github.com/acme/npm", ""},
		{"pypi", "pypi/leaf@1.2", "https://pypi.org/pypi/leaf/1.2/json", `{"info":{"name":"leaf","version":"1.2.0","project_urls":{"Source Code":"https://github.com/acme/python"}}}`, "github.com/acme/python", ""},
		{"rubygems", "gem/leaf@1.2.3", "https://rubygems.org/api/v2/rubygems/leaf/versions/1.2.3.json", `{"name":"leaf","version":"1.2.3","platform":"ruby","metadata":{"source_code_uri":"https://github.com/acme/ruby"}}`, "github.com/acme/ruby", ""},
		{"go", "golang/example.org/leaf@v1.2.3", "https://proxy.golang.org/example.org/leaf/@v/v1.2.3.info", `{"Version":"v1.2.3","Origin":{"VCS":"git","URL":"https://go.googlesource.com/leaf"}}`, "go.googlesource.com/leaf", ""},
		{"cargo", "cargo/leaf@1.2.3", "https://crates.io/api/v1/crates/leaf/1.2.3", `{"version":{"crate":"leaf","num":"1.2.3","repository":"https://github.com/acme/rust"}}`, "github.com/acme/rust", ""},
		{"maven", "maven/org.example/leaf@1.2.3", "https://repo.maven.apache.org/maven2/org/example/leaf/1.2.3/leaf-1.2.3.pom", `<project><groupId>org.example</groupId><artifactId>leaf</artifactId><version>1.2.3</version><scm><url>https://github.com/acme/java</url></scm></project>`, "github.com/acme/java", ""},
		{"nuget", "nuget/Leaf@1.2.3", nugetEndpoint, nugetResponse, "github.com/acme/nuget", ""},
		{"composer", "composer/acme/leaf@1.2.3", "https://packagist.org/packages/acme/leaf.json", `{"package":{"name":"acme/leaf","versions":{"v1.2.3":{"name":"acme/leaf","version":"v1.2.3","source":{"url":"https://github.com/acme/php.git"}}}}}`, "github.com/acme/php", ""},
		{"pub", "pub/leaf@1.2.3", "https://pub.dev/api/packages/leaf/versions/1.2.3", `{"version":"1.2.3","pubspec":{"name":"leaf","version":"1.2.3","repository":"https://github.com/acme/dart/tree/main/pkgs/leaf"}}`, "github.com/acme/dart", "pkgs/leaf"},
		{"hex", "hex/leaf@1.2.3", "https://hex.pm/api/packages/leaf", `{"name":"leaf","meta":{"links":{"Source":"https://github.com/acme/hex"}},"releases":[{"version":"1.2.3"}]}`, "github.com/acme/hex", ""},
		{"julia", "julia/Leaf@1.2.3?uuid=789abcd0-1234-4321-8765-123456789abc", "https://raw.githubusercontent.com/JuliaRegistries/General/master/L/Leaf/Package.toml", "name = 'Leaf'\nuuid = '789abcd0-1234-4321-8765-123456789abc'\nrepo = 'https://github.com/acme/julia.git'\n", "github.com/acme/julia", ""},
		{"hackage", "hackage/leaf@1.2.3", "https://hackage.haskell.org/package/leaf-1.2.3/leaf.cabal", "name: leaf\nversion: 1.2.3\nsource-repository head\n  location: https://github.com/acme/haskell\n", "github.com/acme/haskell", ""},
		{"cran", "cran/leaf@1.2.3", "https://cran.r-project.org/web/packages/leaf/DESCRIPTION", "Package: leaf\nVersion: 1.2.3\nURL: https://example.org/home, https://github.com/acme/r\n", "github.com/acme/r", ""},
		{"cocoapods", "cocoapods/Leaf@1.2.3", "https://raw.githubusercontent.com/CocoaPods/Specs/master/Specs/c/3/b/Leaf/1.2.3/Leaf.podspec.json", `{"name":"Leaf","version":"1.2.3","source":{"git":"https://github.com/acme/apple.git"}}`, "github.com/acme/apple", ""},
	}
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input.json"), filepath.Join(dir, "output.json")
	doc := model.Document{SchemaVersion: "0.1", Project: "benchmark"}
	positive, negative := map[string]string{}, map[string]string{}
	for _, tc := range cases {
		version := "1.2.3"
		if tc.id == "pypi" {
			version = "1.2"
		}
		if tc.id == "go" {
			version = "v1.2.3"
		}
		doc.Components = append(doc.Components, model.Component{ID: tc.id, Kind: "package", Name: "leaf", Version: version, PURL: "pkg:" + tc.purl})
		positive[tc.endpoint] = tc.body
		negative[tc.endpoint] = strings.ReplaceAll(tc.body, "1.2.3", "1.2.4")
		if tc.id == "pypi" {
			negative[tc.endpoint] = strings.Replace(tc.body, "1.2.0", "1.2.0rc1", 1)
		}
		if tc.id == "julia" {
			negative[tc.endpoint] = strings.Replace(tc.body, "789abcd0", "789abcd1", 1)
		}
	}
	negative["https://cran.r-project.org/src/contrib/Archive/leaf/leaf_1.2.3.tar.gz"] = ""
	run := func(responses map[string]string) model.Document {
		t.Helper()
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		writeUpstreamInput(t, input, b)
		count := stubUpstreams(t, responses)
		if rc := runEnrich([]string{input, "--allow-network", "--ecosystem", "all", "--output", output}); rc != 0 {
			t.Fatalf("enrich returned %d", rc)
		}
		if int(count.Load()) != len(responses) {
			t.Fatalf("requests %d, want %d", count.Load(), len(responses))
		}
		got, err := readRavelDocument(output)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	inferred := run(positive)
	if len(inferred.Origins) != 0 || len(inferred.Development) != len(cases) || len(inferred.Coverage.Issues) != 0 {
		t.Fatalf("default lookup changed origins or missed candidates: %+v %+v", inferred.Origins, inferred.Coverage.Issues)
	}
	expected := map[string]example{}
	for _, tc := range cases {
		expected[tc.id] = tc
	}
	for _, d := range inferred.Development {
		tc, ok := expected[d.Occurrence]
		if !ok || d.Status != "inferred_from_default_registry" || d.SafeURL != "https://"+tc.repository || d.Directory != tc.directory || d.Evidence.InputPath != tc.endpoint {
			t.Errorf("incorrect default registry evidence: %+v", d)
		}
		delete(expected, d.Occurrence)
	}
	for _, source := range []string{"https://npm.pkg.github.com", "https://private.example/repo"} {
		doc.Origins = nil
		for _, tc := range cases {
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: tc.id, Kind: "declared_registry", Status: "declared", SafeURL: source})
		}
		if skipped := run(nil); len(skipped.Development) != 0 {
			t.Fatalf("unexpected metadata for %q", source)
		}
	}
	doc.Origins = nil
	for _, tc := range cases {
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: tc.id, Kind: "declared_registry", Status: "declared", SafeURL: registries[tc.id]})
	}
	got := run(positive)
	if len(got.Development) != len(cases) || len(got.Coverage.Issues) != 0 {
		t.Fatalf("got %d candidates, issues %v", len(got.Development), got.Coverage.Issues)
	}
	byID := map[string]model.Development{}
	for _, d := range got.Development {
		byID[d.Occurrence] = d
	}
	for _, tc := range cases {
		d := byID[tc.id]
		ev := d.Evidence
		_, dateErr := time.Parse(time.RFC3339, ev.ObservedAt)
		status := "registry_metadata_candidate"
		if tc.id == "rubygems" {
			status = "registry_metadata"
		}
		if d.SafeURL != "https://"+tc.repository || d.Directory != tc.directory || d.Status != status || ev.InputPath != tc.endpoint || ev.Pointer == "" || dateErr != nil || ev.InputDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(tc.body))) {
			t.Errorf("%s unexpected repository or evidence %+v", tc.id, d)
		}
	}
	miss := run(negative)
	if len(miss.Development) != 0 || len(miss.Coverage.Issues) != len(cases) {
		t.Fatalf("wrong release or UUID: %+v, issues %+v", miss.Development, miss.Coverage.Issues)
	}
	for _, issue := range miss.Coverage.Issues {
		want := "development_source_unavailable"
		switch issue.Scope {
		case "pypi", "npm", "rubygems":
			want = "registry_metadata_identity_mismatch"
		}
		if issue.Code != want || byID[issue.Scope].SafeURL == "" {
			t.Errorf("unexpected issue %+v", issue)
		}
		delete(byID, issue.Scope)
	}
	if path := os.Getenv("RAVEL_UPSTREAM_BENCHMARK_SUMMARY"); path != "" && !t.Failed() {
		s := fmt.Sprintf("### Upstream repository enrichment (separate offline checks)\n\n"+
			"- Repository URL, subdirectory, and evidence matched: **%d/%d**\n"+
			"- Metadata for a different version or UUID was rejected: **%d/%d**\n"+
			"- Inferred default registries were queried and distinguished from actual sources: **%d/%d**\n"+
			"- External lookups for GitHub Packages and private registries: **0**\n\n"+
			"These checks use fixed responses that simulate public services and are counted separately from the shared corpus.\n",
			len(got.Development), len(cases), len(miss.Coverage.Issues), len(cases), len(inferred.Development), len(cases))
		writeUpstreamInput(t, path, []byte(s))
	}
}
