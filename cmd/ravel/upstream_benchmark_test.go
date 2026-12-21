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

const nugetResponse = `{"versionKey":{"system":"NUGET","name":"Leaf","version":"1.2.3"},"relatedProjects":[{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/nuget"}}]}`
const nugetEndpoint = "https://api.deps.dev/v3/systems/NUGET/packages/leaf/versions/1.2.3"

// Keep provider responses and the expected repositories independent of the
// production URL builders. Every provider also returns a valid but unrelated
// release (or a different package UUID for Julia) in the negative round.
func TestUpstreamRepositoryBenchmark(t *testing.T) {
	type example struct{ id, purl, endpoint, body, repository, directory string }
	const deps = "https://api.deps.dev/v3/systems/"
	cases := []example{
		{"npm", "npm/leaf@1.2.3", deps + "NPM/packages/leaf/versions/1.2.3", `{"versionKey":{"system":"NPM","name":"leaf","version":"1.2.3"},"relatedProjects":[{"relationType":"ISSUE_TRACKER","projectKey":{"id":"github.com/other/issues"}},{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/npm"}}]}`, "github.com/acme/npm", ""},
		{"pypi", "pypi/leaf@1.2", deps + "PYPI/packages/leaf/versions/1.2", `{"versionKey":{"system":"PYPI","name":"leaf","version":"1.2.0"},"relatedProjects":[{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/python"}}]}`, "github.com/acme/python", ""},
		{"rubygems", "gem/leaf@1.2.3", deps + "RUBYGEMS/packages/leaf/versions/1.2.3", `{"versionKey":{"system":"RUBYGEMS","name":"leaf","version":"1.2.3"},"relatedProjects":[{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/ruby"}}]}`, "github.com/acme/ruby", ""},
		{"go", "golang/example.org/leaf@v1.2.3", deps + "GO/packages/example.org%2Fleaf/versions/v1.2.3", `{"versionKey":{"system":"GO","name":"example.org/leaf","version":"v1.2.3"},"links":[{"label":"SOURCE_REPO","url":"https://go.googlesource.com/leaf"}]}`, "go.googlesource.com/leaf", ""},
		{"cargo", "cargo/leaf@1.2.3", deps + "CARGO/packages/leaf/versions/1.2.3", `{"versionKey":{"system":"CARGO","name":"leaf","version":"1.2.3"},"relatedProjects":[{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/rust"}}]}`, "github.com/acme/rust", ""},
		{"maven", "maven/org.example/leaf@1.2.3", deps + "MAVEN/packages/org.example:leaf/versions/1.2.3", `{"versionKey":{"system":"MAVEN","name":"org.example:leaf","version":"1.2.3"},"relatedProjects":[{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/java"}}]}`, "github.com/acme/java", ""},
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
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeUpstreamInput(t, input, b)
	run := func(responses map[string]string) model.Document {
		t.Helper()
		count := stubUpstreams(t, responses)
		if rc := runEnrich([]string{input, "--network", "allow", "--ecosystem", "all", "--output", output}); rc != 0 {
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
		if d.SafeURL != "https://"+tc.repository || d.Directory != tc.directory || d.Status != "registry_metadata_candidate" || ev.InputPath != tc.endpoint || ev.Pointer == "" || dateErr != nil || ev.InputDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(tc.body))) {
			t.Errorf("%s unexpected repository or evidence %+v", tc.id, d)
		}
	}
	miss := run(negative)
	if len(miss.Development) != 0 || len(miss.Coverage.Issues) != len(cases) {
		t.Fatalf("wrong release or UUID: %+v, issues %+v", miss.Development, miss.Coverage.Issues)
	}
	for _, issue := range miss.Coverage.Issues {
		if issue.Code != "development_source_unavailable" || byID[issue.Scope].SafeURL == "" {
			t.Errorf("unexpected issue %+v", issue)
		}
		delete(byID, issue.Scope)
	}
	if path := os.Getenv("RAVEL_UPSTREAM_BENCHMARK_SUMMARY"); path != "" && !t.Failed() {
		s := fmt.Sprintf("### 上流リポジトリの補完（独立したオフライン検証）\n\n- 取得先URL・サブディレクトリ・根拠が一致 **%d/%d**\n- 別バージョンまたは別UUIDの情報を採用しなかった **%d/%d**\n\n公開サービスの応答を模した固定データを使っています。共有コーパスの件数には含めません。\n", len(got.Development), len(cases), len(miss.Coverage.Issues), len(cases))
		writeUpstreamInput(t, path, []byte(s))
	}
}
