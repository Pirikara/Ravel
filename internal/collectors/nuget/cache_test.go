package nuget

import (
	"encoding/base64"
	"path/filepath"
	"testing"
)

func TestPackageCacheBindsRecordedFeedToMatchingNuspec(t *testing.T) {
	cache := filepath.Join(t.TempDir(), ".nuget", "packages")
	hash := base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, tc := range []struct{ dir, manifest, markerVersion string }{
		{"alpha", "Alpha", "2"},
		{"beta", "Beta", "1"},
		{"mismatch", "Other", "2"},
	} {
		dir := filepath.Join(cache, tc.dir, "1.2.3")
		putProject(t, filepath.Join(dir, cacheMarker), `{"version":`+tc.markerVersion+`,"contentHash":"`+hash+
			`","source":"http://127.0.0.1:48765/`+tc.dir+`/index.json"}`)
		putProject(t, filepath.Join(dir, tc.dir+".nuspec"), "<package><metadata><id>"+tc.manifest+
			"</id><version>1.2.3.0</version></metadata></package>")
	}
	doc, err := CollectCache(cache, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 || len(doc.Origins) != 1 || len(doc.Edges) != 0 {
		t.Fatal(doc.Components, doc.Origins, doc.Edges)
	}
	for _, c := range doc.Components {
		if c.Version != "1.2.3" || len(c.Hashes) != 0 || len(c.Evidence) != 2 {
			t.Fatalf("cache marker was mistaken for an archive: %#v", c)
		}
		if c.Name == "Alpha" && doc.Origins[0].Occurrence != c.ID {
			t.Fatal(doc.Origins)
		}
	}
	origin := doc.Origins[0]
	if origin.SafeURL != "http://127.0.0.1:48765/alpha/index.json" ||
		origin.Kind != "declared_registry" || origin.Status != "recorded_in_install_metadata" {
		t.Fatal(origin)
	}
}
