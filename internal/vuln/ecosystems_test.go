package vuln

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestLanguageReleaseCoordinatesAndPublisherRanges(t *testing.T) {
	for _, tc := range []struct{ purl, eco, name, lower, upper, rangeText string }{
		{"pkg:golang/github.com/Acme/Module", "Go", "github.com/Acme/Module", "v1.5.0", "v1.10.0", ">= 1.0.0, < 1.10.0"},
		{"pkg:cargo/time", "crates.io", "time", "0.1.4", "0.1.10", "< 0.1.10"},
		{"pkg:maven/org.example/core", "Maven", "org.example:core", "1.9", "1.10", "[1.0,1.10)"},
		{"pkg:nuget/Newtonsoft.Json", "NuGet", "newtonsoft.json", "12.0.3", "13.0.1", ">= 1.0.0, < 13.0.1"},
		{"pkg:gem/rack", "RubyGems", "rack", "2.2.6.1", "2.2.6.2", "< 2.2.6.2"},
		{"pkg:composer/acme/lib", "Packagist", "acme/lib", "1.0.9", "1.0.10", "< 1.0.10"},
		{"pkg:swift/github.com/acme/Tool", "SwiftURL", "github.com/acme/Tool", "1.0.0", "2.0.0", "< 2.0.0"},
		{"pkg:pub/archive", "Pub", "archive", "3.3.7", "3.3.8", "< 3.3.8"},
		{"pkg:hex/plug", "Hex", "plug", "1.3.1", "1.3.2", "< 1.3.2"},
		{"pkg:julia/HTTP?uuid=cd3eb016-35fb-5094-929b-558a96fad6f3", "Julia", "HTTP", "1.10.15", "1.10.17", "< 1.10.17"},
		{"pkg:hackage/aeson", "Hackage", "aeson", "1.5.6.0", "2.0.1.0", ""},
		{"pkg:cran/readxl", "CRAN", "readxl", "1.0.0", "1.1.0", ""},
	} {
		t.Run(tc.eco, func(t *testing.T) {
			c := model.Component{Kind: "package", PURL: tc.purl, Version: tc.lower}
			k := componentKey(c)
			q, ok := osvCoordinate(occurrence{Component: c, Key: k})
			if !ok || q.Package != (osvPackage{tc.eco, tc.name}) {
				t.Fatalf("coordinate %+v %v", q, ok)
			}
			if tc.rangeText != "" {
				if got := repoMatch(k, tc.lower, tc.rangeText); got != affected {
					t.Errorf("affected %s = %s", tc.lower, got)
				}
				if got := repoMatch(k, tc.upper, tc.rangeText); got != unaffected {
					t.Errorf("fixed %s = %s", tc.upper, got)
				}
			}
		})
	}
}

func TestOSVDistributionCoordinates(t *testing.T) {
	for _, tc := range []struct{ purl, eco, name, version string }{
		{"pkg:deb/debian/libssl3?arch=amd64&distro=debian-12", "Debian:12", "openssl", "3.0.2-1"},
		{"pkg:deb/ubuntu/libssl3?arch=amd64&distro=ubuntu-22.04", "Ubuntu:22.04:LTS", "openssl", "3.0.2-1"},
		{"pkg:apk/alpine/libcrypto3?arch=x86_64&distro=alpine-3.21.4", "Alpine:v3.21", "openssl", "3.0.2-1"},
		{"pkg:rpm/almalinux/openssl-libs?arch=x86_64&distro=almalinux-9.6", "AlmaLinux:9", "openssl-libs", "3.0.2-2"},
		{"pkg:rpm/rocky/openssl-libs?arch=x86_64&distro=rocky-9.6", "Rocky Linux:9", "openssl-libs", "3.0.2-2"},
		{"pkg:rpm/azurelinux/openssl-libs?arch=x86_64&distro=azurelinux-3.0", "Azure Linux:3", "openssl-libs", "3.0.2-2"},
		{"pkg:rpm/opensuse-leap/libopenssl3?arch=x86_64&distro=opensuse-leap-15.6", "openSUSE:Leap 15.6", "libopenssl3", "3.0.2-2"},
		{"pkg:apk/wolfi/libcrypto3?arch=x86_64&distro=wolfi-20230201", "Wolfi", "libcrypto3", "3.0.2-2"},
		{"pkg:rpm/fedora/openssl-libs?arch=x86_64&distro=fedora-42", "", "", ""},
		{"pkg:deb/debian/libssl3", "", "", ""},
	} {
		c := model.Component{PURL: tc.purl, Version: "3.0.2-2", SourcePackage: &model.SourcePackage{Name: "openssl", Version: "3.0.2-1"}}
		q, ok := osvCoordinate(occurrence{Key: componentKey(c), Component: c})
		if ok != (tc.eco != "") || q.Package != (osvPackage{tc.eco, tc.name}) || q.Version != tc.version {
			t.Errorf("%s -> %+v, %t", tc.purl, q, ok)
		}
	}
}

func TestDistributionRecordArchitecturesAndErrata(t *testing.T) {
	q := osvQuery{Package: osvPackage{"AlmaLinux:9", "lib"}, Version: "1:1.0-2", Selector: "arch=x86_64"}
	for _, tc := range []struct {
		id, arch, fixed string
		want            bool
	}{
		{"ALSA-2099:0001", "x86_64", "1:1.0-3", true},
		{"ALSA-2099:0001", "aarch64", "1:1.0-3", false},
		{"ALSA-2099:0001", "x86_64", "1:1.0-2", false},
		{"ALBA-2099:0001", "x86_64", "1:1.0-3", false},
	} {
		raw := fmt.Sprintf(`{"id":%q,"modified":"2026-01-01","affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"lib","purl":"pkg:rpm/almalinux/lib?arch=%s"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, tc.id, tc.arch, tc.fixed)
		_, ok, err := decodeOSV(json.RawMessage(raw), q)
		if err != nil || ok != tc.want {
			t.Errorf("%+v -> %t %v", tc, ok, err)
		}
	}
}

func TestRubyInterpreterRepositoryAssessment(t *testing.T) {
	c := model.Component{ID: "runtime", Kind: "package", Name: "ruby", Version: "3.3.12", PURL: "pkg:generic/ruby@3.3.12", Evidence: []model.Evidence{{Collector: "ruby-runtime-elf"}}}
	var a repoAdvisory
	if err := json.Unmarshal([]byte(`{"ghsa_id":"GHSA-test-case-0001","vulnerabilities":[{"package":{"name":"ruby","ecosystem":""},"vulnerable_version_range":"<= 3.3.12","patched_versions":"3.3.13"}]}`), &a); err != nil {
		t.Fatal(err)
	}
	s := Snapshot{RepositoryEnabled: true, Repositories: map[string]repository{"ruby/ruby": {Advisories: []repoAdvisory{a}}}}
	for _, tc := range []struct {
		version string
		count   int
	}{{"3.3.12", 1}, {"3.3.13", 0}} {
		c.Version = tc.version
		occs, err := inventory(model.Document{Components: []model.Component{c}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		fs, _ := match(occs[0], s, nil, nil)
		if len(fs) != tc.count || len(fs) > 0 && fs[0].Status != affected {
			t.Errorf("%s: %+v", tc.version, fs)
		}
	}
}

func TestPackageOnlyOSVQueriesUseReleaseRanges(t *testing.T) {
	for _, tc := range []struct{ eco, name, lower, upper, id string }{
		{"GitHub Actions", "actions/download-artifact", "4.1.2", "4.1.3", "GHSA-cxww-7g56-2vh6"},
		{"WordPress:Plugin", "mystickyelements", "2.0.3", "2.0.4", "CVE-2022-0148"},
	} {
		raw := fmt.Sprintf(`{"id":%q,"modified":"2025-01-01","affected":[{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, tc.id, tc.eco, tc.name, tc.upper)
		for _, v := range []string{tc.lower, tc.upper} {
			q := osvQuery{Package: osvPackage{tc.eco, tc.name}, LocalRanges: true, Version: v}
			got, match, err := decodeOSV([]byte(raw), q)
			if err != nil || got.Uncertain || match != (v == tc.lower) {
				t.Errorf("%s %s %+v %v", tc.name, v, got, err)
			}
		}
	}
}

func TestCVEStructuredPackagesAndLegacySnapshot(t *testing.T) {
	for _, tc := range []struct{ purl, version, fix, scheme string }{
		{"pkg:cargo/time", "1.0.0", "1.2.0", "semver"},
		{"pkg:maven/org.acme/core", "1.0", "1.10", "maven"},
		{"pkg:nuget/Example", "1.0.0", "1.10.0", "nuget"},
		{"pkg:gem/demo", "1.0.2.1", "1.0.2.10", "rubygems"},
		{"pkg:composer/acme/lib", "1.0.0", "1.2.0", "composer"},
		{"pkg:golang/github.com/Acme/Tool", "v1.0.0", "v1.2.0", "semver"},
	} {
		claim := cveClaim{Product: cveProduct{PURL: tc.purl, Default: unaffected, Versions: []interval{{Type: tc.scheme, Version: tc.version, Less: tc.fix, Status: affected}}}}
		for _, v := range []string{tc.version, tc.fix} {
			c := model.Component{ID: "p", Kind: "package", Name: "p", Version: v, PURL: tc.purl}
			k := componentKey(c)
			if k != claim.Product.key() {
				t.Fatal(k, claim.Product.key())
			}
			got := cveMatch(occurrence{Key: k, Component: c}, claim)
			if (got == affected) != (v == tc.version) || got == unknown {
				t.Fatalf("%s@%s %s", tc.purl, v, got)
			}
		}
	}
	doc := model.Document{Components: []model.Component{{ID: "rust", Kind: "package", PURL: "pkg:cargo/time", Version: "1.2.3"}}}
	h, err := inventoryDigest(doc)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(doc, Snapshot{Format: "ravel-advisories-1", Inventory: h, CVEEnabled: true, CVE: cveSource{Records: 1}})
	if err != nil || !r.Partial || len(r.Issues) == 0 || len(r.Findings) > 0 {
		t.Fatal(r, err)
	}
}

func TestGitCommitScopeAndJuliaIdentity(t *testing.T) {
	q := osvQuery{Package: osvPackage{"cargo", "widget"}, Commit: "0123456789012345678901234567890123456789", GitRepo: "acme/widget"}
	for _, tc := range []struct {
		name, repo string
		match      bool
	}{
		{"widget", "acme/widget", true}, {"widget", "other/widget", false}, {"sibling", "acme/widget", false},
	} {
		raw := fmt.Sprintf(`{"id":"OSV-1","modified":"2025-01-01","affected":[{"package":{"name":%q,"ecosystem":"crates.io"},"ranges":[{"type":"GIT","repo":"https://github.com/%s","events":[{"introduced":"0"}]}]}]}`, tc.name, tc.repo)
		_, ok, err := decodeOSV([]byte(raw), q)
		if err != nil || ok != tc.match {
			t.Fatal(tc, ok, err)
		}
	}
	q = osvQuery{Package: osvPackage{"Julia", "HTTP"}, Version: "1.0.0", Selector: "uuid=correct"}
	raw := []byte(`{"id":"JLSEC-1","modified":"2025-01-01","affected":[{"package":{"name":"HTTP","ecosystem":"Julia","purl":"pkg:julia/HTTP?uuid=other"},"versions":["1.0.0"]}]}`)
	if _, ok, err := decodeOSV(raw, q); err != nil || ok {
		t.Fatal(ok, err)
	}
}

func TestRepositoryCVEAndOSVGHSAWithoutAliases(t *testing.T) {
	c := model.Component{ID: "action", Name: "actions/download-artifact", Version: "v4.1.2", Kind: "package", PURL: "pkg:github/actions/download-artifact@v4.1.2", Evidence: []model.Evidence{{Collector: "github-actions-workflow"}}}
	occs, err := inventory(model.Document{Components: []model.Component{c}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	occ := occs[0]
	const repo = "actions/download-artifact"
	const ghsa = "GHSA-cxww-7g56-2vh6"
	const cve = "CVE-2024-42471"
	var a repoAdvisory
	if err = json.Unmarshal([]byte(`{"ghsa_id":"GHSA-cxww-7g56-2vh6","cve_id":"CVE-2024-42471","vulnerabilities":[{"package":{"ecosystem":"actions","name":"actions/download-artifact"},"vulnerable_version_range":">= 4.0.0, < 4.1.3"}]}`), &a); err != nil {
		t.Fatal(err)
	}
	q, ok := osvCoordinate(occ)
	if !ok {
		t.Fatal(occ)
	}
	s := Snapshot{RepositoryEnabled: true, Repositories: map[string]repository{repo: {Advisories: []repoAdvisory{a}}}, OSV: &osvSource{Results: map[string]osvResult{q.key(): {Query: q, Matches: []osvMatch{{ID: ghsa}}}}}}
	f, _ := match(occ, s, nil, nil)
	if len(f) != 1 || f[0].ID != cve || f[0].Status != affected || len(f[0].Evidence) != 2 {
		t.Fatalf("unexpected combined finding %+v", f)
	}
	c.PURL += "#subaction"
	if componentKey(c) == occ.Key {
		t.Fatal("subaction merged with repository root")
	}
}
