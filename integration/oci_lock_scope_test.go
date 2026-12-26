package integration_test

import (
	"fmt"
	"testing"
)

func TestOCINearestLockPlacement(t *testing.T) {
	const installed = "a/node_modules/alpha/package.json"
	pin := func(placement, version, host string) []byte {
		return []byte(fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":{},%q:{"version":%q,"resolved":"https://%s.example/alpha.tgz"}}}`, placement, version, host))
	}
	for _, tt := range []struct{ test, location, version, want string }{
		{"one character scope", "node_modules/alpha", "1.0.0", "https://near.example/alpha.tgz"},
		{"nearer version contradicts ancestor", "node_modules/alpha", "2.0.0", ""},
		{"unrelated placement does not block", "node_modules/beta/node_modules/alpha", "2.0.0", "https://far.example/alpha.tgz"},
	} {
		t.Run(tt.test, func(t *testing.T) {
			layout := ociTestLayout(t)
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: []ociTestEntry{
				{name: "package-lock.json", data: pin("a/node_modules/alpha", "1.0.0", "far")},
				{name: "a/package-lock.json", data: pin(tt.location, tt.version, "near")},
				{name: installed, data: []byte(`{"name":"alpha","version":"1.0.0"}`)},
			}}}))
			doc, output, code := ociTestScan(t, layout)
			if code != 0 || len(doc.Components) != 1 {
				t.Fatalf("scan: %d %s", code, output)
			}
			if tt.want == "" {
				if len(doc.Origins) != 0 || len(doc.Components[0].Evidence) != 1 {
					t.Fatalf("correlated a contradictory lock: %+v", doc.Origins)
				}
			} else if len(doc.Origins) != 1 || doc.Origins[0].SafeURL != tt.want || doc.Origins[0].Status != "correlated_from_lockfile" {
				t.Fatalf("expected %s, got %+v", tt.want, doc.Origins)
			}
		})
	}
}

func TestOCINearestLockVersionAcrossManagers(t *testing.T) {
	for _, tt := range []struct {
		name, lock, format, manifest string
		installed                    []byte
	}{
		{"python", "requirements.txt", "Some_Project==%s\n", "app/site-packages/some_project-1.0.0.dist-info/METADATA",
			[]byte("Metadata-Version: 2.3\nName: some-project\nVersion: 1.0.0\n")},
		{"ruby", "Gemfile.lock", "GEM\n  remote: https://reg.example\n  specs:\n    alpha (%s)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  alpha\n",
			"app/gems/3.3.0/specifications/alpha-1.0.0.gemspec", ociTestInstalledRubySpec("alpha", "1.0.0", "ruby")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			layout := ociTestLayout(t)
			ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: []ociTestEntry{
				{name: tt.lock, data: []byte(fmt.Sprintf(tt.format, "1.0.0"))},
				{name: "app/" + tt.lock, data: []byte(fmt.Sprintf(tt.format, "2.0.0"))},
				{name: tt.manifest, data: tt.installed},
			}}}))
			doc, output, code := ociTestScan(t, layout)
			if code != 0 || len(doc.Components) != 1 || len(doc.Components[0].Evidence) != 1 || len(doc.Origins) != 0 {
				t.Fatalf("unexpected ancestor match: %d %s", code, output)
			}
		})
	}
}
