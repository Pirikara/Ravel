package integration_test

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestOfflinePackagePURLs(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "yarn.lock")
	qualityWrite(t, lock, []byte(`__metadata:
  version: 8
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    alias: "npm:@acme/thing@^1.0.0"
    web: "workspace:*"
  linkType: soft
"alias@npm:@acme/thing@^1.0.0":
  version: 1.2.3
  resolution: "@acme/thing@npm:1.2.3"
  dependencies:
    leaf: "npm:2.0.0-rc.1"
  linkType: hard
"leaf@npm:2.0.0-rc.1":
  version: 2.0.0-rc.1
  resolution: "leaf@npm:2.0.0-rc.1"
  linkType: hard
"web@workspace:*":
  version: 1.0.0
  resolution: "web@workspace:packages/web"
  linkType: soft
`))
	checkExportedPURLs(t, lock, []string{"pkg:npm/%40acme/thing@1.2.3", "pkg:npm/leaf@2.0.0-rc.1"})
	for _, tc := range []struct {
		fixture string
		want    []string
	}{
		{"npm-v1", []string{"pkg:npm/alpha@1.0.0"}},
		{"npm-workspace-graph", []string{"pkg:npm/builder@1.2.0", "pkg:npm/peer@2.0.0-rc.1", "pkg:npm/shared@1.3.0"}},
		{"yarn-classic-optional", []string{"pkg:npm/main@1.0.0?download_url=https:%2F%2Fregistry.example.test%2Fmain%2F-%2Fmain-1.0.0.tgz", "pkg:npm/native@2.0.0"}},
		{"requirements-basic", []string{"pkg:pypi/idna@3.7", "pkg:pypi/requests@2.32.3"}},
		{"pdm-no-manifest", []string{"pkg:pypi/standalone@1.0.0"}},
		{"pdm-basic", []string{"pkg:pypi/alpha@1.0.0", "pkg:pypi/beta@2.0.0"}},
		{"maven-classifier", []string{"pkg:maven/org.example/asset@2.0.0", "pkg:maven/org.example/asset@2.0.0?classifier=dist&type=zip"}},
		{"nuget-packages-config-basic", []string{"pkg:nuget/Microsoft.Net.Compilers@4.1.0", "pkg:nuget/NLog@5.2.0", "pkg:nuget/Newtonsoft.Json@13.0.3"}},
		{"cabal-freeze-basic", []string{"pkg:hackage/Cabal@3.2.1.0", "pkg:hackage/HTTP@4000.3.16", "pkg:hackage/HUnit@1.6.2.0"}},
		{"pub-old-hosted", []string{"pkg:pub/old_package@0.9.0"}},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			checkExportedPURLs(t, filepath.Join("..", "testdata", "fixtures", tc.fixture), tc.want)
		})
	}
}

// An exporter can preserve every PURL it receives while the collector
// silently omitted them. Derive the expected identifiers from fixture data.
func checkExportedPURLs(t *testing.T, lock string, want []string) {
	t.Helper()
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		t.Run(format, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out.json")
			qualityCLI(t, 0, "scan", lock, "--format", format, "--output", out)
			var doc struct {
				Components []struct{ PURL string }
				Packages   []struct {
					ExternalRefs []struct{ ReferenceType, ReferenceLocator string }
				}
			}
			if err := json.Unmarshal(qualityRead(t, out), &doc); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range doc.Components {
				if c.PURL != "" {
					got = append(got, c.PURL)
				}
			}
			for _, p := range doc.Packages {
				for _, r := range p.ExternalRefs {
					if r.ReferenceType == "purl" {
						got = append(got, r.ReferenceLocator)
					}
				}
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v want %v", got, want)
			}
		})
	}
}

func TestOfflineArchivePURLs(t *testing.T) {
	for _, tc := range []struct{ file, want string }{
		{"npm/ravel-packed-sample-2.3.4.tgz", "pkg:npm/%40ravel/packed-sample@2.3.4"},
		{"nuget/Ravel.Beta.1.2.3.nupkg", "pkg:nuget/Ravel.Beta@1.2.3"},
		{"python/ravel_wheel_sample-1.2.3-py3-none-any.whl", "pkg:pypi/ravel-wheel-sample@1.2.3"},
		{"ruby/ravel-archive-sample-1.2.3.gem", "pkg:gem/ravel-archive-sample@1.2.3"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			checkExportedPURLs(t, filepath.Join("..", "testdata", "artifacts", tc.file), []string{tc.want})
		})
	}
}
