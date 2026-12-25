package pnpm

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestStoreManifest(t *testing.T) {
	// The local directory cases use names produced by pnpm 10 offline.
	for _, tc := range []struct{ key, name, dir string }{
		{"demo@file:../lib", "demo", "demo@file+..+lib"},
		{"demo@file:../Lib", "demo", "demo@file+..+Lib_3aa263bcfc2c66d39211033d987a7477"},
		{"file:../Lib", "demo", "file+..+Lib"},
		{"demo@http://127.0.0.1:56050/demo.tgz?x=1", "demo", "demo@http+++127.0.0.1+56050+demo.tgz+x=1"},
		{`demo@file:a\b*c"d<e>f|g#h`, "demo", "demo@file+a+b+c+d+e+f+g+h"},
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

func TestUnquotedTarballQuery(t *testing.T) {
	const data = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      demo:
        specifier: https://mirror.example.test/demo.tgz?x=1
        version: https://mirror.example.test/demo.tgz?x=1
packages:
  demo@https://mirror.example.test/demo.tgz?x=1:
    resolution: {integrity: sha512-AAAA, tarball: https://mirror.example.test/demo.tgz?x=1}
    version: 1.2.3
snapshots:
  demo@https://mirror.example.test/demo.tgz?x=1: {}
`
	file := filepath.Join(t.TempDir(), "lock.yaml")
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	doc, paths, err := CollectVirtualStore(file, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || len(doc.Origins) != 1 || doc.Origins[0].SafeURL != "https://mirror.example.test/demo.tgz" {
		t.Fatalf("incorrect tarball source: %+v", doc.Origins)
	}
	c := doc.Components[0]
	if paths[c.ID] != "demo@https+++mirror.example.test+demo.tgz+x=1/node_modules/demo/package.json" {
		t.Errorf("unexpected store manifest %q", paths[c.ID])
	}
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data)))
	for _, e := range []model.Evidence{c.Evidence[0], doc.Origins[0].Evidence} {
		if strings.Contains(e.Pointer, "?") || e.InputDigest != hash {
			t.Errorf("wrong original evidence: %+v", e)
		}
	}
	if err := os.WriteFile(file, []byte(strings.Replace(data, "?x=1}", "?x=1", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CollectVirtualStore(file, "demo"); err == nil {
		t.Error("malformed resolution was accepted")
	}
}
