package common

import "testing"

func TestDefaultNpmRegistry(t *testing.T) {
	for _, tc := range []struct {
		resolved string
		want     bool
	}{
		{"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz", true},
		{"registry.npmjs.org", true},
		{"https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz", true},
		{"registry.yarnpkg.com", true},
		{"https://registry.npmjs.org.evil.test/is-number/-/is-number-7.0.0.tgz", false},
		{"https://registry.yarnpkg.com.evil.test/is-number/-/is-number-7.0.0.tgz", false},
		{"https://registry.example.test/is-number/-/is-number-7.0.0.tgz", false},
		{"https://registry.yarnpkg.com/other/path", false},
		{"file:../local-package", false},
		{"https://registry.npmjs.org/other/path", false},
	} {
		if got := DefaultNpmRegistry(tc.resolved); got != tc.want {
			t.Fatalf("DefaultNpmRegistry(%q) = %v, want %v", tc.resolved, got, tc.want)
		}
	}
	if got := NpmPURL("@scope/tool", "1.0.0"); got != "pkg:npm/%40scope/tool@1.0.0" {
		t.Fatalf("scoped npm PURL not canonical: %s", got)
	}
}

func TestPURLVersion(t *testing.T) {
	if got := PURLVersion("v3.5.1+incompatible"); got != "v3.5.1%2Bincompatible" {
		t.Fatalf("plus was not encoded: %q", got)
	}
	if got := GoModulePURL("github.com/blang/semver", "v3.5.1+incompatible"); got != "pkg:golang/github.com/blang/semver@v3.5.1%2Bincompatible" {
		t.Fatalf("Go PURL version is not canonical: %q", got)
	}
}

func TestGoPURLPreservesModuleCase(t *testing.T) {
	for _, tc := range []struct{ path, version, want string }{
		{"example.com/Acme/Library", "v1.0.0", "pkg:golang/example.com/Acme/Library@v1.0.0"},
		{"example.com/acme/library", "v1.0.0", "pkg:golang/example.com/acme/library@v1.0.0"},
		{"example.com/Acme/Library", "v2.0.0+incompatible", "pkg:golang/example.com/Acme/Library@v2.0.0%2Bincompatible"},
		{"Example.com/Acme/Library", "v1.0.0", ""},
	} {
		if got := GoModulePURL(tc.path, tc.version); got != tc.want {
			t.Fatalf("GoModulePURL(%q, %q) = %q, want %q", tc.path, tc.version, got, tc.want)
		}
	}
	if got := GoMainModulePURL("example.com/SourceApp"); got != "pkg:golang/example.com/SourceApp" {
		t.Fatal("main module case lost", got)
	}
}

func TestGoDomainOnlyModulePURL(t *testing.T) {
	for _, path := range []string{"gocloud.dev", "go.opencensus.io", "example.test"} {
		if got := GoModulePURL(path, "v1.2.3"); got != "pkg:golang/"+path+"@v1.2.3" {
			t.Errorf("domain-only module %s lost its PURL: %s", path, got)
		}
		if got := GoMainModulePURL(path); got != "pkg:golang/"+path {
			t.Errorf("domain-only main module %s lost its PURL: %s", path, got)
		}
	}
	for _, path := range []string{"local", ".", "..", "Example.test"} {
		if got := GoMainModulePURL(path); got != "" {
			t.Errorf("invalid or local-only module acquired registry identity: %s", got)
		}
	}
}
