package bundler_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/bundler"
	"github.com/Pirikara/Ravel/internal/export"
)

func writeLock(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Gemfile.lock")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGraphOriginsAndRedaction(t *testing.T) {
	path := writeLock(t, `GEM
  remote: https://user:supersecret@registry.example.test/gems?token=hidden#private
  specs:
    alpha (1.0.0)
      beta (~> 2.0)
    beta (2.1.0)

GIT
  remote: https://user:anothersecret@git.example.test/team/gitgem.git?auth=hidden
  revision: 0123456789abcdef0123456789abcdef01234567
  specs:
    gitgem (0.3.0)
      beta

PATH
  remote: ../localgem
  specs:
    localgem (0.1.0)

DEPENDENCIES
  alpha
  gitgem!
  localgem!
`)
	doc, err := bundler.Collect(path, "sample")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Coverage.Packages != 4 || doc.Coverage.Edges != 5 {
		t.Fatalf("unexpected graph: %#v", doc.Coverage)
	}
	if doc.Coverage.GraphState != "complete_for_scope" || doc.Coverage.OriginState != "complete_for_scope" {
		t.Fatalf("unexpected coverage: %#v", doc.Coverage)
	}
	if len(doc.Origins) != 4 {
		t.Fatalf("got %d origins", len(doc.Origins))
	}
	for _, component := range doc.Components {
		want := ""
		switch component.Name {
		case "alpha":
			want = "pkg:gem/alpha@1.0.0?repository_url=https:%2F%2Fregistry.example.test%2Fgems"
		case "beta":
			want = "pkg:gem/beta@2.1.0?repository_url=https:%2F%2Fregistry.example.test%2Fgems"
		case "gitgem":
			want = "pkg:gem/gitgem@0.3.0?vcs_url=git%2Bhttps:%2F%2Fgit.example.test%2Fteam%2Fgitgem.git%400123456789abcdef0123456789abcdef01234567"
		}
		if component.PURL != want {
			t.Fatalf("source-specific identity: %#v", component)
		}
	}
	var sawRegistry, sawGit, sawPath bool
	for _, o := range doc.Origins {
		switch o.Kind {
		case "declared_registry":
			sawRegistry = o.SafeURL == "https://registry.example.test/gems"
		case "vcs":
			sawGit = o.SafeURL == "https://git.example.test/team/gitgem.git" && o.Revision == "0123456789abcdef0123456789abcdef01234567"
		case "local":
			sawPath = o.LocalPath == "../localgem"
		}
	}
	if !sawRegistry || !sawGit || !sawPath {
		t.Fatalf("origin semantics lost: %#v", doc.Origins)
	}
	if len(doc.Development) != 1 || doc.Development[0].SafeURL != "https://git.example.test/team/gitgem.git" || doc.Development[0].Status != "inferred_from_vcs_source" {
		t.Fatalf("Bundler Git source was not exposed as a development candidate: %#v", doc.Development)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cdx, err := export.CycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{raw, cdx} {
		for _, secret := range []string{"supersecret", "anothersecret", "hidden", "user:"} {
			if strings.Contains(string(payload), secret) {
				t.Fatalf("secret leaked into output: %s", secret)
			}
		}
	}
}

func TestAmbiguousPackageKeepsDistinctOccurrences(t *testing.T) {
	path := writeLock(t, `GEM
  remote: https://one.example.test/
  specs:
    foo (1.0.0)
    parent (2.0.0)
      foo

GEM
  remote: https://two.example.test/
  specs:
    foo (1.0.0)

DEPENDENCIES
  parent
`)
	doc, err := bundler.Collect(path, "sample")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Coverage.Packages != 3 || doc.Coverage.GraphState != "partial" || doc.Coverage.OriginState != "complete_for_scope" {
		t.Fatalf("unexpected coverage: %#v", doc.Coverage)
	}
	if doc.Coverage.Edges != 1 {
		t.Fatalf("ambiguous dependency should be omitted: %#v", doc.Edges)
	}
	if len(doc.Origins) != 3 {
		t.Fatalf("sources should remain distinct: %#v", doc.Origins)
	}
}

func TestMultiplePlatformsDoNotBecomeUnconditionalSBOMEdges(t *testing.T) {
	path := writeLock(t, `GEM
  remote: https://rubygems.org/
  specs:
    alpha (1.0.0)
      beta
    beta (2.0.0-x86_64-linux)

PLATFORMS
  ruby
  x86_64-linux

DEPENDENCIES
  alpha
`)
	doc, err := bundler.Collect(path, "sample")
	if err != nil {
		t.Fatal(err)
	}
	if doc.Coverage.GraphState != "partial" || len(doc.Edges) != 2 {
		t.Fatalf("expected conditional graph, got %#v", doc.Coverage)
	}
	for _, e := range doc.Edges {
		if e.Condition == "" {
			t.Fatalf("unconditional edge: %#v", e)
		}
	}
	var foundPlatform bool
	for _, c := range doc.Components {
		if c.Name == "beta" {
			foundPlatform = c.Version == "2.0.0" && c.Platform == "x86_64-linux" && strings.Contains(c.PURL, "platform=x86_64-linux")
		}
	}
	if !foundPlatform {
		t.Fatalf("platform variant lost: %#v", doc.Components)
	}
	cdx, err := export.CycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Dependencies []any `json:"dependencies"`
	}
	if err := json.Unmarshal(cdx, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Dependencies) != 0 {
		t.Fatalf("conditional edges leaked into CycloneDX: %s", cdx)
	}
}

func TestBundlerPlatformLinksUseBothEndpoints(t *testing.T) {
	lock := `GEM
  remote: https://rubygems.org/
  specs:
    core (1.0-x86_64-linux)
      leaf (= 2.0)
    core (1.0)
      leaf (= 2.0)
    leaf (2.0)
    leaf (2.0-x86_64-linux-gnu)
    leaf (2.0-x86_64-linux-musl)

PLATFORMS
  x86_64-linux-musl
  ruby
  arm64-darwin
  x86_64-linux
  ruby

DEPENDENCIES
  core
`
	doc, err := bundler.Collect(writeLock(t, lock), "test")
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{"root": "root"}
	for _, c := range doc.Components {
		keys[c.ID] = c.Name + "/" + c.Platform
	}
	want := map[string]string{
		"root core/":             "platform=arm64-darwin,ruby",
		"root core/x86_64-linux": "platform=x86_64-linux,x86_64-linux-musl",
		"core/ leaf/":            "platform=arm64-darwin,ruby",
		"core/x86_64-linux leaf/x86_64-linux-gnu":  "platform=x86_64-linux",
		"core/x86_64-linux leaf/x86_64-linux-musl": "platform=x86_64-linux-musl",
	}
	for _, edge := range doc.Edges {
		key := keys[edge.From] + " " + keys[edge.To]
		if condition, ok := want[key]; !ok || edge.Condition != condition {
			t.Fatalf("unexpected link %q: %q", key, edge.Condition)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("missing links: %v", want)
	}
	spdx, err := export.SPDX23(doc)
	if err != nil || strings.Contains(string(spdx), `"DEPENDS_ON"`) {
		t.Fatalf("conditional links projected as unconditional: %v %s", err, spdx)
	}
}

func TestBundlerVariantSelection(t *testing.T) {
	for _, tc := range []struct{ name, specs, platform, want, issue string }{
		{"darwin", "a (1-arm64-darwin)\n    a (1-universal-darwin)", "arm64-darwin-23", "arm64-darwin", ""},
		{"specific darwin release", "a (1-arm64-darwin)\n    a (1-universal-darwin-23)", "arm64-darwin-23", "universal-darwin-23", ""},
		{"unversioned darwin", "a (1-arm64-darwin-23)\n    a (1-universal-darwin)", "arm64-darwin", "universal-darwin", ""},
		{"musl", "a (1-x86_64-linux-gnu)\n    a (1-x86_64-linux-musl)", "x86_64-linux-musl", "x86_64-linux-musl", ""},
		{"incompatible", "a (1-x86_64-linux-gnu)", "x86_64-linux-musl", "", "unresolved_dependency"},
		{"no target", "a (1)\n    a (1-java)", "", "", "ambiguous_dependency"},
		{"different releases", "a (1)\n    a (2-java)", "java", "", "ambiguous_dependency"},
		{"different sources", "a (1)\n\nGEM\n  remote: https://other.invalid/\n  specs:\n    a (1-java)", "java", "", "ambiguous_dependency"},
		{"duplicate", "a (1-java)\n    a (1-java)", "java", "", "ambiguous_dependency"},
		{"tie", "a (1-arm64-darwin-21)\n    a (1-arm64-darwin-22)", "arm64-darwin", "", "ambiguous_dependency"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lock := "GEM\n  remote: https://rubygems.org/\n  specs:\n    " + tc.specs + "\n"
			if tc.platform != "" {
				lock += "\nPLATFORMS\n  " + tc.platform + "\n"
			}
			doc, err := bundler.Collect(writeLock(t, lock+"\nDEPENDENCIES\n  a\n"), "test")
			if err != nil {
				t.Fatal(err)
			}
			if tc.issue != "" {
				for _, problem := range doc.Coverage.Issues {
					if problem.Code == tc.issue && len(doc.Edges) == 0 && doc.Coverage.GraphState == "partial" {
						return
					}
				}
			} else if len(doc.Edges) == 1 && doc.Edges[0].Condition == "" {
				for _, c := range doc.Components {
					if doc.Edges[0].To == c.ID && c.Platform == tc.want {
						return
					}
				}
			}
			t.Fatalf("unexpected selection: %#v %#v", doc.Edges, doc.Coverage)
		})
	}
}

func TestBundlerTieOnlyOmitsAffectedTarget(t *testing.T) {
	doc, err := bundler.Collect(writeLock(t, `GEM
  remote: https://rubygems.org/
  specs:
    a (1-arm64-darwin-21)
    a (1-arm64-darwin-22)

PLATFORMS
  arm64-darwin
  arm64-darwin-22

DEPENDENCIES
  a
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Edges) != 1 || doc.Edges[0].Condition != "platform=arm64-darwin-22" {
		t.Fatalf("expected only the exact match: %#v", doc.Edges)
	}
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "ambiguous_dependency" {
			return
		}
	}
	t.Fatal("missing ambiguity diagnostic")
}
