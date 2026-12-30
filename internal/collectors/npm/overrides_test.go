package npm

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func scanOverride(t *testing.T, version int, packages, manifest string) model.Document {
	t.Helper()
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lock, []byte(fmt.Sprintf(`{"lockfileVersion":%d,"packages":%s}`, version, packages)), 0600); err != nil {
		t.Fatal(err)
	}
	if manifest != "" {
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := Collect(lock, "test")
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func hasIssue(doc model.Document, code string) bool {
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}

// Reduced from the seven unresolved requests in the original three project locks.
func TestNpmManifestOverrides(t *testing.T) {
	for _, tc := range []struct{ owner, name, request, record, override string }{
		{"@jest/reporters", "glob", "^13.0.6", `"version":"11.1.0"`, "^11.1.0"},
		{"jest-config", "glob", "^13.0.6", `"version":"11.1.0"`, "^11.1.0"},
		{"jest-runtime", "glob", "^13.0.6", `"version":"11.1.0"`, "^11.1.0"},
		{"test-exclude", "glob", "^10.4.1", `"version":"11.1.0"`, "^11.1.0"},
		{"glob/node_modules/minimatch", "brace-expansion", "^2.0.2", `"version":"5.0.12"`, "^5.0.8"},
		{"test-exclude/node_modules/minimatch", "brace-expansion", "^1.1.7", `"version":"5.0.12"`, "^5.0.8"},
		{"ajv", "uri-js", "^4.2.2", `"name":"uri-js-replace","version":"1.0.1"`, "npm:uri-js-replace@^1.0.1"},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			packages := fmt.Sprintf(`{"":{},"node_modules/%s":{"version":"1.0.0","dependencies":{"%s":"%s"}},"node_modules/%s":{%s}}`, tc.owner, tc.name, tc.request, tc.name, tc.record)
			manifest := fmt.Sprintf(`{"overrides":{"%s":"%s"}}`, tc.name, tc.override)
			for _, version := range []int{2, 3} {
				alone := scanOverride(t, version, packages, "")
				if len(alone.Edges) != 0 || !hasIssue(alone, "unresolved_dependency") {
					t.Fatal("changed lock-only semantics")
				}
				paired := scanOverride(t, version, packages, manifest)
				if len(paired.Edges) != 1 || hasIssue(paired, "unresolved_dependency") {
					t.Fatalf("v%d: edges %v, issues %v", version, paired.Edges, paired.Coverage.Issues)
				}
				e := paired.Edges[0]
				if e.Kind != "depends_on" || e.Evidence.Collector != "npm-manifest" || e.Evidence.Pointer != "/overrides/"+tc.name || e.Evidence.InputDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest))) {
					t.Fatalf("wrong edge or evidence: %+v", e)
				}
				if len(paired.Components) != len(alone.Components) || len(paired.InputSnapshots) != 1 || paired.InputSnapshots[0].Kind != "npm-lock-file" {
					t.Fatal("changed inventory")
				}
			}
		})
	}
}

func TestNpmOverrideBoundaries(t *testing.T) {
	const packages = `{"":{"dependencies":{"app":"1"}},"node_modules/app":{"version":"1.0.0","dependencies":{"@s/leaf":"1"}},"node_modules/@s/leaf":{"version":"2.0.0"}}`
	for _, tc := range []struct {
		name, overrides, reason string
		count                   int
	}{
		{"object", `{"@s/leaf":{".":"2"}}`, "", 2},
		{"wrong-version", `{"@s/leaf":"3"}`, "unresolved_dependency", 1},
		{"alias-wrong-name", `{"@s/leaf":"npm:other@2"}`, "unresolved_dependency", 1},
		{"non-registry", `{"@s/leaf":"file:../x"}`, "unsupported_lock_feature", 1},
		{"unknown-ref", `{"@s/leaf":"$missing"}`, "unsupported_lock_feature", 1},
		{"invalid", `{"@s/leaf":23}`, "unsupported_lock_feature", 1},
		{"version-specific", `{"@s/leaf@1":"2"}`, "unsupported_lock_feature", 1},
		{"conflict", `{"app":"2"}`, "unsupported_lock_feature", 1},
		{"nested-conflict", `{"other":{"@s/leaf":"3"},"@s/leaf":"2"}`, "unsupported_lock_feature", 1},
		{"deeper-nesting", `{"app":{"other":{"@s/leaf":"3"}},"@s/leaf":"2"}`, "unsupported_lock_feature", 1},
		{"qualified-parent", `{"app@1":{"@s/leaf":"2"}}`, "unsupported_lock_feature", 1},
		{"no-replacement", `{"@s/leaf":"*"}`, "unresolved_dependency", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := scanOverride(t, 3, packages, `{"dependencies":{"app":"1"},"overrides":`+tc.overrides+`}`)
			if len(doc.Edges) != tc.count || tc.reason != "" && !hasIssue(doc, tc.reason) {
				t.Fatalf("edges %v issues %v", doc.Edges, doc.Coverage.Issues)
			}
			if tc.name == "object" {
				for _, e := range doc.Edges {
					if e.From != "root" && e.Evidence.Pointer != "/overrides/@s~1leaf/." {
						t.Fatal(e)
					}
				}
			}
		})
	}
	stale := scanOverride(t, 3, packages, `{"overrides":{"@s/leaf":"2"}}`)
	if len(stale.Edges) != 1 || !hasIssue(stale, "manifest_freshness_unverified") {
		t.Fatal("stale manifest changed graph")
	}
	near := strings.Replace(packages, `"node_modules/@s/leaf"`, `"node_modules/app/node_modules/@s/leaf":{"version":"1.0.0"},"node_modules/@s/leaf"`, 1)
	doc := scanOverride(t, 3, near, `{"dependencies":{"app":"1"},"overrides":{"@s/leaf":"2"}}`)
	if len(doc.Edges) != 1 || !hasIssue(doc, "unresolved_dependency") {
		t.Fatal("fell through an incompatible nearest slot")
	}
	bundled := strings.Replace(packages, `"version":"2.0.0"`, `"version":"2.0.0","inBundle":true`, 1)
	doc = scanOverride(t, 3, bundled, `{"dependencies":{"app":"1"},"overrides":{"@s/leaf":"2"}}`)
	if len(doc.Edges) != 1 || !hasIssue(doc, "unresolved_dependency") {
		t.Fatal("overrode a bundled dependency")
	}
}

func TestNpmProdShadowsPeer(t *testing.T) {
	doc := scanOverride(t, 3, `{"":{},"node_modules/ajv-formats":{"version":"3.0.1","dependencies":{"ajv":"^8.0.0"},"peerDependencies":{"ajv":"^8.0.0"},"peerDependenciesMeta":{"ajv":{"optional":true}}},"node_modules/ajv":{"version":"8.1.0"}}`, "")
	if len(doc.Edges) != 1 || doc.Edges[0].Kind != "depends_on" || hasIssue(doc, "conditional_graph") {
		t.Fatal(doc.Edges)
	}
}

func TestNpmParentOverrideAndReference(t *testing.T) {
	// An unrelated package requests the same hoisted occurrence. It must
	// not inherit the esbuild plugin's rule merely because it resolves there.
	packages := `{"":{"devDependencies":{"esbuild-plugin-istanbul":"^0.3.0","nyc":"^18.0.0","other":"1"}},
    "node_modules/esbuild-plugin-istanbul":{"version":"0.3.0","dependencies":{"nyc":"^15.1.0"}},
    "node_modules/other":{"version":"1.0.0","dependencies":{"nyc":"^15.1.0"}},
    "node_modules/nyc":{"version":"18.0.0"}}`
	manifest := `{"devDependencies":{"esbuild-plugin-istanbul":"^0.3.0","nyc":"^18.0.0","other":"1"},"overrides":{"esbuild-plugin-istanbul":{"nyc":"$nyc"}}}`
	doc := scanOverride(t, 3, packages, manifest)
	names := map[string]string{}
	for _, c := range doc.Components {
		names[c.ID] = c.Name
	}
	if len(doc.Edges) != 4 || !hasIssue(doc, "unresolved_dependency") {
		t.Fatal(doc.Edges, doc.Coverage.Issues)
	}
	for _, e := range doc.Edges {
		if e.From != "root" && (names[e.From] != "esbuild-plugin-istanbul" || names[e.To] != "nyc" || e.Evidence.Pointer != "/overrides/esbuild-plugin-istanbul/nyc") {
			t.Fatal(e)
		}
	}
}

func TestNpmRootDevShadowsPeer(t *testing.T) {
	doc := scanOverride(t, 3, `{"":{"devDependencies":{"marked":"^18.4.4"},"peerDependencies":{"marked":">=4 <19"}},"node_modules/marked":{"version":"18.4.4"}}`, "")
	if len(doc.Edges) != 1 || doc.Edges[0].Kind != "direct_dev" || hasIssue(doc, "conditional_graph") {
		t.Fatal(doc.Edges)
	}
}

func TestNpmVersionlessLocalLink(t *testing.T) {
	// mocha's local test loader has a name but no version in its lock.
	const packages = `{"":{"devDependencies":{"@test/loader":"./fixtures/loader"}},
        "node_modules/@test/loader":{"link":true,"resolved":"fixtures/loader"},
        "fixtures/loader":{"name":"@test/loader"}}`
	doc := scanOverride(t, 3, packages, "")
	if len(doc.Components) != 1 || len(doc.Edges) != 1 || !hasIssue(doc, "version_unresolved") || hasIssue(doc, "unresolved_dependency") {
		t.Fatal(doc.Components, doc.Edges, doc.Coverage.Issues)
	}
	c, e := doc.Components[0], doc.Edges[0]
	if c.Kind != "application" || c.Name != "@test/loader" || c.Version != "" || c.PURL != "" || e.From != "root" || e.To != c.ID || e.Kind != "direct_dev" || doc.Coverage.GraphState != "partial" {
		t.Fatal(c, e, doc.Coverage)
	}
	wrong := strings.Replace(packages, "./fixtures/loader", "./other", 1)
	if got := scanOverride(t, 3, wrong, ""); len(got.Edges) != 0 || !hasIssue(got, "unresolved_dependency") {
		t.Fatal(got.Edges)
	}
	unlinked := scanOverride(t, 3, `{"":{},"fixtures/local":{"name":"local"},"node_modules/a":{"name":"a"}}`, "")
	if len(unlinked.Components) != 0 {
		t.Fatal(unlinked.Components)
	}
}

func TestNpmRootRelativeLinkOverride(t *testing.T) {
	const packages = `{"":{"devDependencies":{"stub":"file:stubs/stub"}},
		"node_modules/stub":{"link":true,"resolved":"stubs/stub"},
		"stubs/stub":{"version":"0.0.0"},
		"node_modules/consumer":{"version":"1.0.0","dependencies":{"stub":"^2.0.0"}}}`
	const manifest = `{"devDependencies":{"stub":"file:stubs/stub"},"overrides":{"stub":"$stub"}}`
	alone := scanOverride(t, 3, packages, "")
	if len(alone.Components) != 2 || len(alone.Edges) != 1 || alone.Edges[0].Kind != "direct_dev" || !hasIssue(alone, "unresolved_dependency") {
		t.Fatal(alone.Components, alone.Edges)
	}
	paired := scanOverride(t, 3, packages, manifest)
	if len(paired.Edges) != 2 || hasIssue(paired, "unresolved_dependency") {
		t.Fatal(paired.Edges, paired.Coverage.Issues)
	}
	for _, e := range paired.Edges {
		if e.To != alone.Edges[0].To || e.From != "root" && e.Evidence.Pointer != "/overrides/stub" {
			t.Fatal(e)
		}
	}
	alias := scanOverride(t, 3, strings.ReplaceAll(packages, "stubs/stub", "stubs/other"), "")
	if len(alias.Components) != 1 || len(alias.Edges) != 0 {
		t.Fatal("assumed an alias supplied a missing local identity", alias.Components)
	}
}

func TestNpmWorkspaceLinkToRoot(t *testing.T) {
	const packages = `{"":{"name":"@a/root","version":"1.0.0"},
		"packages/app":{"name":"app","version":"2.0.0","dependencies":{"@a/root":"file:../../"}},
		"node_modules/@a/root":{"link":true,"resolved":""}}`
	doc := scanOverride(t, 3, packages, "")
	if len(doc.Components) != 1 || len(doc.Edges) != 1 || doc.Edges[0].From != doc.Components[0].ID ||
		doc.Edges[0].To != "root" || doc.Edges[0].Kind != "depends_on" || hasIssue(doc, "unresolved_dependency") {
		t.Fatal(doc.Components, doc.Edges, doc.Coverage.Issues)
	}
	for _, broken := range []string{
		strings.Replace(packages, `,"resolved":""`, "", 1),
		strings.Replace(packages, `"resolved":""`, `"resolved":null`, 1),
		strings.Replace(packages, `"resolved":""`, `"resolved":"../outside"`, 1),
		strings.Replace(packages, "file:../../", "file:../", 1),
		strings.Replace(packages, "@a/root", "unrelated", 1),
	} {
		doc := scanOverride(t, 3, broken, "")
		if len(doc.Edges) != 0 || !hasIssue(doc, "unresolved_dependency") {
			t.Fatal(broken, doc.Edges)
		}
	}
}
