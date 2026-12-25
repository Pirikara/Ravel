package pnpm

import (
	"strings"
	"testing"
)

func TestStoreManifest(t *testing.T) {
	// The local directory cases use names produced by pnpm 10 offline.
	for _, tc := range []struct{ key, name, dir string }{
		{"demo@file:../lib", "demo", "demo@file+..+lib"},
		{"demo@file:../long-" + strings.Repeat("0", 120), "demo", "demo@file+..+long-" + strings.Repeat("0", 69) + "_b301906457e962f613e74a38ff675c97"},
		{"/@test/pkg@1.0.0(peer@2.0.0)", "@test/pkg", "@test+pkg@1.0.0_peer@2.0.0"},
		{"demo@1.0.0(patch_hash=abc)(a@1(b@2))(c@3)", "demo", "demo@1.0.0_patch_hash=abc_a@1_b@2__c@3"},
	} {
		if got, want := storeManifest(tc.key, tc.name), tc.dir+"/node_modules/"+tc.name+"/package.json"; got != want {
			t.Errorf("store manifest %q: got %q, want %q", tc.key, got, want)
		}
	}
}

func TestStoreDirectory(t *testing.T) {
	var pkg packageEntry
	pkg.Resolution.Type = "directory"
	pkg.Resolution.Directory = "../packages/lib"
	for _, tc := range []struct {
		key  string
		want bool
	}{
		{"@test/lib@file:///build/root/packages/lib", true},
		{"@test/lib@file:///build/root/other/lib", false},
		{"@test/lib@file:///build/root/notpackages/lib", false},
		{"@test/lib@file://server/packages/lib", false},
		{"@test/lib@file:../other/lib", false},
	} {
		if _, ok := storeDirectory(tc.key, pkg); ok != tc.want {
			t.Errorf("%q: got %v", tc.key, ok)
		}
	}
}
