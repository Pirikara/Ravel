package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Pirikara/Ravel/internal/vuln"
)

type imageAdvisoryTransport func(*http.Request) (*http.Response, error)

func (f imageAdvisoryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVulnMixedImageReleaseBoundaries(t *testing.T) {
	// The newer layer upgrades one binary. Debian's Source field carries
	// the advisory version even when a binary was rebuilt (+b1).
	layout := ociTestLayout(t)
	const unreadable = "usr/local/lib/python3.13/site-packages/broken-1.0.dist-info/METADATA"
	status := "Package: libexample1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1+b1\nSource: example (1.0-1)\n\nPackage: libfixed\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0-1\nSource: other\n\n"
	image := ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: []ociTestEntry{
		{name: unreadable, data: []byte("Version: 1.0\n")},
		{name: "etc/os-release", data: []byte("ID=debian\nVERSION_ID=\"12\"\n")},
		{name: "var/lib/dpkg/status", data: []byte(status)},
		{name: "usr/local/lib/python3.13/site-packages/example-2.0.dist-info/METADATA", data: []byte("Metadata-Version: 2.3\nName: example\nVersion: 2.0\n")},
		{name: "usr/local/bundle/specifications/rack-2.2.6.1.gemspec", data: ociTestInstalledRubySpec("rack", "2.2.6.1", "ruby")},
	}}})
	ociTestIndex(t, layout, image)
	doc, out, code := ociTestScan(t, layout)
	if code != 0 {
		t.Fatalf("scan: %s", out)
	}
	if dotnetIssue(doc, "image_language_packages_unscanned") || dotnetIssue(doc, "image_package_metadata_not_found") {
		t.Fatalf("installed metadata was collected: %#v", doc.Coverage)
	}
	dir := t.TempDir()
	expected := map[string]bool{"Debian:12/example@1.0-1": true, "Debian:12/other@2.0-1": false, "PyPI/example@2.0": false, "RubyGems/rack@2.2.6.1": true}
	seen := map[string]bool{}
	var mu sync.Mutex
	prior := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prior })
	http.DefaultTransport = imageAdvisoryTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://api.osv.dev/v1/query" {
			return nil, fmt.Errorf("unexpected endpoint %s", req.URL)
		}
		var q struct {
			Package struct{ Name, Ecosystem string }
			Version string
		}
		if err := json.NewDecoder(req.Body).Decode(&q); err != nil {
			return nil, err
		}
		key := q.Package.Ecosystem + "/" + q.Package.Name + "@" + q.Version
		hit, ok := expected[key]
		if !ok {
			return nil, fmt.Errorf("unexpected coordinate %s", key)
		}
		mu.Lock()
		seen[key] = true
		mu.Unlock()
		text := "{}"
		if hit {
			text = fmt.Sprintf(`{"vulns":[{"id":"CVE-2099-12345","published":"2025-12-10T00:00:00Z","modified":"2026-01-01","affected":[{"package":{"ecosystem":%q,"name":%q}}]}]}`, q.Package.Ecosystem, q.Package.Name)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewBufferString(text))}, nil
	})
	_, err := vuln.Collect(context.Background(), doc, vuln.Options{Network: true, OSV: true, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.json")
	command := exec.Command(executable, "vuln", layout, "--network", "deny", "--sources", "osv", "--cache-dir", dir, "--format", "json", "--output", report)
	if b, err := command.CombinedOutput(); err != nil {
		t.Fatalf("cached image scan: %v: %s", err, b)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var result vuln.Report
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 4 || len(result.OSVCheckedAt) != 4 || len(result.Findings) != 2 {
		t.Fatalf("queries %v; findings %+v; issues %+v", seen, result.Findings, result.Issues)
	}
	if cov := result.CoverageByEcosystem["deb"]; cov == nil || cov.Occurrences != 2 || cov.OSVChecked != 2 {
		t.Fatalf("Debian coverage %+v", cov)
	}
	foundPath := false
	for _, issue := range result.Issues {
		if issue.Source == "inventory" && issue.Reason == "python_installed_metadata_invalid" && issue.Target == unreadable {
			foundPath = true
		}
	}
	if !result.Partial || !foundPath {
		t.Fatalf("missing unreadable METADATA path: %+v", result.Issues)
	}
	got := map[string]bool{}
	for _, f := range result.Findings {
		got[f.Name] = true
		if f.Status != "affected" || len(f.Locations) == 0 || len(f.Evidence) != 1 || f.Evidence[0].Published != "2025-12-10T00:00:00Z" || f.Evidence[0].Observed == "" {
			t.Errorf("unattributed finding %+v", f)
		}
	}
	if !got["debian/libexample1"] || !got["rack"] {
		t.Fatalf("findings %v", got)
	}
}
