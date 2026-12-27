package integration_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The two subprojects have the same coordinates. Only one records the
// installed source. The other has a declaration from the upper layer.
func TestOCIExportOccurrencePreservation(t *testing.T) {
	layout := ociTestLayout(t)
	first := imageNpmInstalledEntries()
	first[0].data = []byte(`{"name":"alpha","version":"1.0.0","_resolved":"https://registry.example.test/alpha.tgz"}`)
	second := imageNpmInstalledEntries()
	for i := range second {
		second[i].name = strings.Replace(second[i].name, "app/", "other/", 1)
	}
	base := append(first, second...)
	base = append(base, ociTestEntry{name: "app/package-lock.json", data: []byte(imageNpmLock)},
		ociTestEntry{name: "other/package-lock.json", data: []byte(imageNpmLock)},
		ociTestEntry{name: "lib/application.jar", data: javaFixtureArchive(t, "java-boot", "boot.jar")})
	updated := strings.ReplaceAll(imageNpmLock, "registry.example.test", "second.example.test")
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{
		{entries: base}, {entries: []ociTestEntry{{name: "other/package-lock.json", data: []byte(updated)}}},
	}))
	doc, output, code := ociTestScan(t, layout)
	if code != 0 || len(doc.Components) != 7 {
		t.Fatalf("scan: %d %s", code, output)
	}
	var alpha, otherAlpha, beta, otherBeta string
	for _, c := range doc.Components {
		switch {
		case strings.HasPrefix(c.Context, "location=app/node_modules/alpha;"):
			alpha = c.ID
		case strings.HasPrefix(c.Context, "location=app/node_modules/beta;"):
			beta = c.ID
		case strings.HasPrefix(c.Context, "location=other/node_modules/alpha;"):
			otherAlpha = c.ID
		case strings.HasPrefix(c.Context, "location=other/node_modules/beta;"):
			otherBeta = c.ID
		}
	}
	if alpha == "" || beta == "" || otherAlpha == "" || otherBeta == "" {
		t.Fatal("missing placements")
	}
	origins := map[string]string{}
	for _, o := range doc.Origins {
		origins[o.Occurrence] = o.Status + " " + o.SafeURL
	}
	if origins[alpha] != "recorded_in_install_metadata https://registry.example.test/alpha.tgz" ||
		origins[otherAlpha] != "correlated_from_lockfile https://second.example.test/alpha.tgz" {
		t.Fatalf("incorrect native origins: %v", origins)
	}
	var lockDigest string
	links := map[string]string{}
	contained := 0
	for _, e := range doc.Edges {
		if e.Kind == "contains" {
			contained++
		}
		if e.Evidence.Method == "image-lockfile-correlation" {
			if e.Condition != "lockfile_installation=unverified" {
				t.Fatalf("missing installation qualifier: %+v", e)
			}
			links[e.From] = e.To
			lockDigest = e.Evidence.InputDigest
		}
	}
	if len(links) != 2 || links[alpha] != beta || links[otherAlpha] != otherBeta || contained != 2 {
		t.Fatalf("unexpected native graph: %v, %d nested archives", links, contained)
	}
	if lockDigest == "" || len(doc.Development) == 0 || doc.Development[0].Evidence.InputDigest == "" || lockDigest == doc.Development[0].Evidence.InputDigest {
		t.Fatal("missing distinct lock and upstream evidence")
	}
	for format, data := range checkImageExports(t, layout, doc) {
		t.Run(format, func(t *testing.T) {
			if format == "cyclonedx-json" {
				checkArchiveLocations(t, data)
			}
			// Alter actual CLI output. The checks below must reject parseable
			// records, not just malformed JSON.
			reject := func(t *testing.T, altered string) {
				t.Helper()
				if altered == string(data) || !json.Valid([]byte(altered)) {
					t.Fatal("ineffective mutation")
				}
				read := readCDXImageFacts
				if format == "spdx-json" {
					read = readSPDXImageFacts
				}
				if _, err := read([]byte(altered)); err != nil {
					t.Fatal(err)
				}
				if compareImageFacts(doc, format, []byte(altered)) == nil {
					t.Fatal("accepted altered image export")
				}
			}
			t.Run("standard source URL", func(t *testing.T) {
				// Leave every comment and structured annotation intact.
				field := "url"
				if format == "spdx-json" {
					field = "downloadLocation"
				}
				key := fmt.Sprintf(`"%s": `, field)
				reject(t, strings.Replace(string(data), key+`"https://second.example.test/alpha.tgz"`, key+`""`, 1))
			})
			t.Run("swap owners", func(t *testing.T) {
				key := "bom-ref"
				if format == "spdx-json" {
					key = "SPDXID"
				}
				ref := func(id string) string { return fmt.Sprintf(`"%s": "%s"`, key, imageExportID(format, id)) }
				reject(t, strings.NewReplacer(ref(alpha), ref(otherAlpha), ref(otherAlpha), ref(alpha)).Replace(string(data)))
			})
			for _, m := range []struct{ name, before, after string }{
				{"rewire target", `\"to\":\"` + beta, `\"to\":\"` + otherBeta},
				{"drop evidence", "ravel:lockfileEvidence", "ravel:other"},
				{"stale path", "!/other/package-lock.json", "!/app/package-lock.json"},
				{"promote origin", `\"status\":\"correlated_from_lockfile`, `\"status\":\"recorded_in_install_metadata`},
				{"promote edge", "lockfile_installation=unverified", "lockfile_installation=verified"},
				{"move installation", "location=other/node_modules/alpha", "location=app/node_modules/alpha"},
				{"upstream evidence", doc.Development[0].SafeURL, "https://example.test/changed"},
				{"lock digest", lockDigest, "sha256:" + strings.Repeat("1", 64)},
				{"upstream digest", doc.Development[0].Evidence.InputDigest, "sha256:" + strings.Repeat("2", 64)},
				{"source status", "status: correlated_from_lockfile", "status: recorded_in_install_metadata"},
			} {
				t.Run(m.name, func(t *testing.T) {
					reject(t, strings.ReplaceAll(string(data), m.before, m.after))
				})
			}
		})
	}
}

// Only the outer file is physically present at this path. Its members and
// the lockfile metadata must not become additional filesystem occurrences.
func checkArchiveLocations(t *testing.T, data []byte) {
	t.Helper()
	var bom struct{ Components []cdxImageItem }
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	var got []string
	queue := bom.Components
	for len(queue) > 0 {
		c := queue[0]
		queue = append(queue[1:], c.Components...)
		for _, o := range c.Evidence.Occurrences {
			got = append(got, c.Name+" "+o.Location)
		}
	}
	if len(got) != 1 || got[0] != "com.example:boot-app /lib/application.jar" {
		t.Fatalf("unexpected physical locations: %v", got)
	}
}
