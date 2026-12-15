package vuln

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestRepositoryLinkedProductIdentity(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "advisories", "flask")
	read := func(name string, target any) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, target); err != nil {
			t.Fatal(err)
		}
	}
	const repo = "pallets/flask"
	for _, variant := range []string{"linked", "different vendor", "different product", "different upstream", "different GHSA", "different CVE", "different packageName", "registry specified", "ambiguous packages", "inferred upstream", "private distribution", "withdrawn"} {
		t.Run(variant, func(t *testing.T) {
			var advisories []repoAdvisory
			var cve cveRecord
			read("repository.json", &advisories)
			read("CVE-2023-30861.json", &cve)
			a := &advisories[0]
			container := cve.Containers.CNA
			p := container.Affected[0]
			c := occurrence{Component: model.Component{Version: "2.3.1"}, Key: coordinate{"pypi", "flask"}, Repositories: map[string]bool{repo: true}}
			switch variant {
			case "different vendor":
				p.Vendor = "other"
			case "different product":
				p.Product = "sibling"
			case "different upstream":
				container.References[0].URL = repositoryAdvisoryURL("pallets/sibling", a.ID)
			case "different GHSA":
				container.References[0].URL = repositoryAdvisoryURL(repo, "GHSA-xxxx-yyyy-zzzz")
			case "different CVE":
				cve.Metadata.ID = "CVE-2099-0001"
			case "different packageName":
				p.Name = "sibling"
			case "registry specified":
				p.Collection = "https://example.org"
			case "ambiguous packages":
				other := a.Packages[0]
				other.Package.Ecosystem = "npm"
				a.Packages = append(a.Packages, other)
			case "inferred upstream":
				c.Repositories[repo] = false
			case "private distribution":
				c.IdentityIssue = "non-default distribution"
			case "withdrawn":
				a.Withdrawn = "2025-01-01"
			}
			s := Snapshot{RepositoryEnabled: true, CVEEnabled: true, Repositories: map[string]repository{repo: {Advisories: advisories}}}
			links := map[string][]cveClaim{}
			if link := container.advisoryReference(p); link != "" {
				links[link] = []cveClaim{{RepositoryAdvisory: link, ID: cve.Metadata.ID, Product: p}}
			}
			found, _ := match(c, s, nil, links)
			matched := false
			for _, f := range found {
				for _, e := range f.Evidence {
					matched = matched || e.Source == "cvelistV5"
				}
			}
			if matched != (variant == "linked") {
				t.Fatalf("CVE evidence: %v, findings: %+v", matched, found)
			}
		})
	}
}

func TestRepositoryRanges(t *testing.T) {
	for _, tc := range []struct{ eco, v, expr, want string }{
		{"npm", "1.2.3", ">= 1.0.0, < 2.0.0", affected},
		{"npm", "2.0.0", ">= 1.0.0, < 2.0.0", unaffected},
		{"npm", "1.2.3-beta.1", ">=1.2.3-beta.0 <1.2.3", affected},
		{"npm", "latest", "< 2.0.0", unknown},
		{"npm", "1.2.3", "", unknown},
		{"pypi", "1!2.0rc1", ">= 1!1.0, <= 1!2.0rc1", affected},
		{"pypi", "2.0.post1", ">= 2.0, < 3.0", affected},
		{"pypi", "2.0.0", "< 2.0", unaffected},
		{"pypi", "2.2.4", "3.1.0", unaffected},
		{"pypi", "3.1.0", "3.1.0", affected},
	} {
		if got := repoMatch(coordinate{tc.eco, "lib"}, tc.v, tc.expr); got != tc.want {
			t.Errorf("%s %s %q = %s, want %s", tc.eco, tc.v, tc.expr, got, tc.want)
		}
	}
}

func TestCVEVersionChanges(t *testing.T) {
	var a cveClaim
	err := json.Unmarshal([]byte(`{"affected":{"defaultStatus":"unaffected","versions":[{"version":"1.0.0","versionType":"semver","lessThan":"3.0.0","status":"affected","changes":[{"at":"1.5.0","status":"unaffected"},{"at":"2.0.0","status":"affected"}]}]}}`), &a)
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{"0.9.0": unaffected, "1.0.0": affected, "1.5.0": unaffected, "2.0.0": affected, "3.0.0": unaffected, "*": unknown} {
		c := occurrence{Component: model.Component{Version: v}, Key: coordinate{"npm", "lib"}}
		if got := cveMatch(c, a); got != want {
			t.Errorf("%s = %s, want %s", v, got, want)
		}
	}
}

func TestEvidenceForLocalArchiveAndSystemPackage(t *testing.T) {
	egg := model.Component{Name: "Example_Lib", PURL: "pkg:generic/pypi/Example_Lib@1.0", Evidence: []model.Evidence{{Collector: "python-egg"}}}
	if key := componentKey(egg); key != (coordinate{"pypi", "example-lib"}) {
		t.Fatal(key)
	}
	for _, collector := range []string{"npm-archive", "python-wheel", "python-egg"} {
		origins := []model.Origin{{Kind: "local", Evidence: model.Evidence{Method: "artifact-inspection", Collector: collector}}}
		if got := identityIssue(model.Component{}, origins); got != "" {
			t.Fatalf("%s archive: %s", collector, got)
		}
		origins[0].Evidence.Method = "manifest-analysis"
		if got := identityIssue(model.Component{}, origins); got == "" {
			t.Fatal("path dependency treated as registry distribution")
		}
	}
	c := model.Component{Evidence: []model.Evidence{{Method: "installed-file-ownership"}}}
	if identityIssue(c, nil) == "" {
		t.Fatal("OS backport status cannot be inferred from a language version")
	}
}

func TestSharedWorkloadAndEmbeddedPackage(t *testing.T) {
	kube := func(name string) model.Component {
		return model.Component{ID: name, Kubernetes: &model.KubernetesIdentity{Kind: "Deployment", Name: name}}
	}
	doc := model.Document{Components: []model.Component{kube("first"), kube("second"), kube("other"), {ID: "image", Image: &model.ImageIdentity{Reference: "demo@sha256:123"}}, {ID: "middle"}, {ID: "package"}}}
	doc.Edges = []model.Edge{
		{From: "first", To: "image", Kind: "depends_on"}, {From: "second", To: "image", Kind: "depends_on"},
		{From: "other", To: "image", Kind: "contains", Condition: "optional"},
		{From: "image", To: "middle", Kind: "contains"}, {From: "middle", To: "package", Kind: "embedded"},
		{From: "middle", To: "dependency", Kind: "depends_on"},
	}
	findings := []Finding{{Component: "package"}, {Component: "dependency"}}
	attachDeployments(doc, findings)
	ds := findings[0].Deployments
	if len(ds) != 3 || ds[0].Resource != "Deployment/first" || ds[1].Component != "image" || ds[2].Resource != "Deployment/second" || len(findings[1].Deployments) != 0 {
		t.Fatalf("%+v", findings)
	}
}

func TestConditionalCVEVersionBoundary(t *testing.T) {
	var claim cveClaim
	err := json.Unmarshal([]byte(`{"conditional":true,"affected":{"packageURL":"pkg:nuget/Newtonsoft.Json","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"13.0.1","versionType":"semver 2.0.0","status":"affected"}]}}`), &claim)
	if err != nil {
		t.Fatal(err)
	}
	c := occurrence{Key: coordinate{"nuget", "newtonsoft.json"}}
	for _, tc := range []struct {
		version     string
		conditional bool
		want        string
	}{
		{"12.0.3", true, unknown}, {"13.0.1", true, unaffected}, {"13.1.0", true, unaffected},
		{"12.0.3", false, affected}, {"0.0.0-alpha", false, affected}, {"13.0.1", false, unaffected},
		{"13.0.1-rc.1", false, affected},
	} {
		c.Version, claim.Conditional = tc.version, tc.conditional
		if got := cveMatch(c, claim); got != tc.want {
			t.Errorf("%+v got %s", tc, got)
		}
	}
	c.Version = "13.0.1"
	claim.Conditional = true
	claim.Product.Versions[0].Type = "unknown ordering"
	if got := cveMatch(c, claim); got != unknown {
		t.Fatal(got)
	}
}

func TestExplicitRepositoryFixSpecificity(t *testing.T) {
	const repo = "example/lib"
	var a repoAdvisory
	if err := json.Unmarshal([]byte(`{"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-2099-12345","vulnerabilities":[{"package":{"name":"lib","ecosystem":"npm"},"vulnerable_version_range":"< 2.0.0","patched_versions":"1.2.3"}]}`), &a); err != nil {
		t.Fatal(err)
	}
	c := occurrence{Component: model.Component{Version: "1.2.3"}, Key: coordinate{"npm", "lib"}, Repositories: map[string]bool{repo: true}}
	for _, tc := range []struct {
		name, version, expr, upper, through string
		stale, verified                     bool
		want                                string
	}{
		{"broad claim", "1.2.3", "1.0.0", "2.0.0", "", false, true, ""},
		{"exact contrary claim", "1.2.3", "1.2.3", "", "", false, true, conflicting},
		{"single-release interval", "1.2.3", "1.2.3", "", "1.2.3", false, true, conflicting},
		{"stale fix", "1.2.3", "1.0.0", "2.0.0", "", true, true, affected},
		{"unverified fix", "1.2.3", "1.0.0", "2.0.0", "", false, false, affected},
		{"before fix", "1.2.2", "1.0.0", "2.0.0", "", false, true, affected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.Version = tc.version
			c.Repositories[repo] = tc.verified
			a.CachedOnly = tc.stale
			claim := cveClaim{ID: a.CVE, Product: cveProduct{Versions: []interval{{Version: tc.expr, Less: tc.upper, Through: tc.through, Type: "semver", Status: affected}}}}
			s := Snapshot{CVEEnabled: true, RepositoryEnabled: true, Repositories: map[string]repository{repo: {Advisories: []repoAdvisory{a}}}}
			fs, _ := match(c, s, []cveClaim{claim}, nil)
			if tc.want == "" && len(fs) != 0 || tc.want != "" && (len(fs) != 1 || fs[0].Status != tc.want) {
				t.Fatalf("want %q got %+v", tc.want, fs)
			}
		})
	}
}

func TestRepositoryAssessmentBoundaries(t *testing.T) {
	k := coordinate{"npm", "lib"}
	for _, tc := range []struct{ v, expr, fix, want string }{
		{"1.1.0", ">=1.2.0, <1.4.0", "1.4.0", unaffected},
		{"1.1.0", ">=1.2.0, <1.4.0", "1.3.1, 1.4.0", unaffected},
		{"1.2.0", ">=1.2.0, <1.4.0", "1.4.0", affected},
		{"1.4.0", ">=1.2.0, <=1.4.0", "1.4.0", unaffected},
		{"1.4.1", ">=1.2.0, <1.4.0", "1.4.0", unaffected},
		{"1.8.1", "<=1.7.9", "1.8.2", unknown},
		{"1.8.0-rc.1", "<1.8.0", "1.8.0", unaffected},
		{"2.0.0+custom", "<=2.0.0", "2.0.0+other", affected},
		{"v1.2.3+build", "<2.0.0", "1.2.3+build", unaffected},
		{"1.2.3+build", "<2.0.0", "v1.2.3+build", unaffected},
		{"1.2.3", "<2.0.0", "1.2.3+build", affected},
		{"v1.2.3+build", "<2.0.0", "1.2.3+Build", affected},
	} {
		got, _, _ := repositoryAssessment(k, tc.v, tc.expr, tc.fix)
		if got != tc.want {
			t.Errorf("%+v got %s", tc, got)
		}
	}
}

func TestZeroReleaseSpecificity(t *testing.T) {
	c := occurrence{Component: model.Component{Version: "0.0.0"}, Key: coordinate{"npm", "lib"}}
	for _, tc := range []struct {
		lower, less, through, typ string
		broad                     bool
	}{
		{"0", "1.0.0", "", "semver", true},
		{"0", "1.0.0", "", "SemVer 2.0.0", true},
		{"0.0.0", "1.0.0", "", "semver", false},
		{"0", "", "0.0.0", "semver", false},
		{"0", "", "", "semver", false},
	} {
		product := cveProduct{Versions: []interval{{Version: tc.lower, Less: tc.less, Through: tc.through, Type: tc.typ, Status: affected}}}
		if got := broadCVEClaim(c, &product); got != tc.broad {
			t.Errorf("%+v got broad=%v", tc, got)
		}
	}
}

func TestRepositoryGapResolution(t *testing.T) {
	const repo = "example/lib"
	var advisory repoAdvisory
	if err := json.Unmarshal([]byte(`{"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-2099-12345","vulnerabilities":[{"package":{"name":"lib","ecosystem":"npm"},"vulnerable_version_range":"<=1.7.9","patched_versions":"1.8.2"}]}`), &advisory); err != nil {
		t.Fatal(err)
	}
	c := occurrence{Component: model.Component{Version: "1.8.1"}, Key: coordinate{"npm", "lib"}, Repositories: map[string]bool{repo: true}}
	s := Snapshot{CVEEnabled: true, RepositoryEnabled: true, Repositories: map[string]repository{repo: {Advisories: []repoAdvisory{advisory}}}}
	claims := []cveClaim{{ID: advisory.CVE, Product: cveProduct{Default: unaffected, Versions: []interval{{Version: "1.0.0", Less: "1.8.0", Type: "semver", Status: affected}}}}}
	for _, tc := range []struct {
		name   string
		claims []cveClaim
		stale  bool
		want   string
	}{
		{"repository alone", nil, false, unknown},
		{"current CVE excludes version", claims, false, ""},
		{"stale CVE", claims, true, unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.CVE.CachedOnly = tc.stale
			fs, _ := match(c, s, tc.claims, nil)
			if tc.want == "" && len(fs) != 0 || tc.want != "" && (len(fs) != 1 || fs[0].Status != tc.want) {
				t.Fatalf("want %q got %+v", tc.want, fs)
			}
		})
	}
}
