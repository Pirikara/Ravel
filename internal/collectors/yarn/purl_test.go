package yarn

import "testing"

func TestBerryPURLResolution(t *testing.T) {
	for _, tc := range []struct {
		ref, purl string
		ambiguous bool
	}{
		{"npm:1.2.3", "pkg:npm/leaf@1.2.3", false},
		{"virtual:abc123#npm:1.2.3", "pkg:npm/leaf@1.2.3", false},
		{"npm:1.2.3::__archiveUrl=https%3A%2F%2Fmirror.example%2Fleaf.tgz", "pkg:npm/leaf@1.2.3?download_url=https:%2F%2Fmirror.example%2Fleaf.tgz", false},
		{"npm:1.2.3::__archiveUrl=", "", true},
		{"patch:leaf@npm%3A1.2.3#./patches/leaf.patch", "", true},
		{"file:./leaf.tgz", "", true},
		{"npm:1.2.4", "", true},
		{"npm:^1.2.3", "", true},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			data := []byte("__metadata:\n  version: 8\n\"leaf@npm:^1\":\n  version: 1.2.3\n  resolution: \"leaf@" + tc.ref + "\"\n  linkType: hard\n")
			doc, err := collectBerry("yarn.lock", "example", data)
			if err != nil || len(doc.Components) != 1 {
				t.Fatalf("collect: %v %+v", err, doc.Components)
			}
			c := doc.Components[0]
			if c.PURL != tc.purl || c.RegistryAmbiguous != tc.ambiguous {
				t.Fatalf("unexpected identity: %+v", c)
			}
		})
	}
}

func TestClassicMissingResolvedSource(t *testing.T) {
	for _, tc := range []struct{ selector, want string }{
		{"^1.2.0", "pkg:npm/leaf@1.2.3"},
		{"npm:@test/other@^1.0.0", "pkg:npm/%40test/other@1.2.3"},
		{"git+https://example.test/project.git", ""},
		{"file:../leaf", ""},
	} {
		t.Run(tc.selector, func(t *testing.T) {
			data := []byte("# yarn lockfile v1\n\"leaf@" + tc.selector + "\":\n  version \"1.2.3\"\n")
			doc, err := collectClassic("yarn.lock", "example", data)
			if err != nil || len(doc.Components) != 1 || doc.Components[0].PURL != tc.want {
				t.Fatalf("collect: %v %+v", err, doc.Components)
			}
		})
	}
}

func TestClassicBareAliasPURLRequiresExactVersion(t *testing.T) {
	for _, tc := range []struct{ version, want string }{
		{"latest", ""},
		{"1.0.0-rc.1", "pkg:npm/other@1.0.0-rc.1"},
	} {
		data := []byte("# yarn lockfile v1\n\"leaf@npm:other\":\n  version \"" + tc.version + "\"\n")
		doc, err := collectClassic("yarn.lock", "example", data)
		if err != nil || len(doc.Components) != 1 || doc.Components[0].PURL != tc.want {
			t.Fatalf("%s: %v %+v", tc.version, err, doc.Components)
		}
	}
}
