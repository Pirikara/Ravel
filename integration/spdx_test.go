package integration_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestSPDX23AllFixtures(t *testing.T) {
	t.Parallel()
	schemaBytes, err := os.ReadFile(filepath.Join("..", "internal", "sbomschema", "spdx-2.3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schemaDocument any
	if err := json.Unmarshal(schemaBytes, &schemaDocument); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	const schemaID = "https://spdx.org/rdf/terms/2.3"
	if err := compiler.AddResource(schemaID, schemaDocument); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(schemaID)
	if err != nil {
		t.Fatal(err)
	}
	fixtures, err := os.ReadDir(filepath.Join("..", "testdata", "fixtures"))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range fixtures {
		name := entry.Name()
		if !entry.IsDir() || name == "bun-legacy" || strings.HasSuffix(name, "-unsupported") || strings.HasPrefix(name, "java-") {
			continue
		}
		count++
		t.Run(name, func(t *testing.T) {
			fixture := filepath.Join("..", "testdata", "fixtures", name)
			if name == "github-actions-basic" {
				fixture = filepath.Join(fixture, ".github", "workflows", "ci.yml")
			}
			spdxPath := filepath.Join(t.TempDir(), "sbom.spdx.json")
			ravelPath := filepath.Join(t.TempDir(), "ravel.json")
			cmd := exec.Command(executable, "scan", fixture, "--format", "spdx-json", "--output", spdxPath)
			cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=1700000000")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("SPDX scan failed: %v: %s", err, out)
			}
			if out, err := exec.Command(executable, "scan", fixture, "--format", "ravel-json", "--output", ravelPath).CombinedOutput(); err != nil {
				t.Fatalf("Ravel scan failed: %v: %s", err, out)
			}
			spdxBytes, err := os.ReadFile(spdxPath)
			if err != nil {
				t.Fatal(err)
			}
			var raw any
			if err := json.Unmarshal(spdxBytes, &raw); err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(raw); err != nil {
				t.Fatalf("SPDX schema failed: %v", err)
			}
			ravelBytes, err := os.ReadFile(ravelPath)
			if err != nil {
				t.Fatal(err)
			}
			var doc model.Document
			if err := json.Unmarshal(ravelBytes, &doc); err != nil {
				t.Fatal(err)
			}
			var output struct {
				Version           string   `json:"spdxVersion"`
				DocumentDescribes []string `json:"documentDescribes"`
				CreationInfo      struct {
					Created string `json:"created"`
				} `json:"creationInfo"`
				Packages []struct {
					ID               string `json:"SPDXID"`
					Name             string `json:"name"`
					Comment          string `json:"comment"`
					DownloadLocation string `json:"downloadLocation"`
					SourceInfo       string `json:"sourceInfo"`
					FilesAnalyzed    bool   `json:"filesAnalyzed"`
					ExternalRefs     []struct {
						Type    string `json:"referenceType"`
						Locator string `json:"referenceLocator"`
					} `json:"externalRefs"`
				} `json:"packages"`
			}
			if err := json.Unmarshal(spdxBytes, &output); err != nil {
				t.Fatal(err)
			}
			if output.Version != "SPDX-2.3" || output.CreationInfo.Created != "2023-11-14T22:13:20Z" || len(output.Packages) != len(doc.Components)+1 || len(output.DocumentDescribes) != 1 || output.DocumentDescribes[0] != "SPDXRef-Root" {
				t.Fatalf("unexpected SPDX document structure: %+v", output)
			}
			allowedDownloads := map[string]map[string]bool{}
			hasOrigins := map[string]bool{}
			for _, c := range doc.Components {
				hash := sha256.Sum256([]byte(c.ID))
				id := "SPDXRef-Package-" + hex.EncodeToString(hash[:])
				allowedDownloads[id] = map[string]bool{"NOASSERTION": true}
				for _, origin := range doc.Origins {
					if origin.Occurrence != c.ID {
						continue
					}
					hasOrigins[id] = true
					// Native origins already contain sanitized, contextual source
					// locations; check their projection without reclassifying a
					// known package filename using the generic URL filter.
					clean := origin.SafeURL
					if origin.Kind == "download_url" && clean != "" {
						allowedDownloads[id][clean] = true
					}
					if origin.Kind == "vcs" && origin.VCSType != "" && origin.Revision != "" && clean != "" {
						location := origin.VCSType + "+" + clean + "@" + origin.Revision
						if subdir, ok := strings.CutPrefix(origin.Target, "subdirectory="); ok {
							location += "#" + subdir
						}
						allowedDownloads[id][location] = true
					}
				}
			}
			allowedDownloads["SPDXRef-Root"] = map[string]bool{"NOASSERTION": true}
			ids := map[string]bool{}
			purls := map[string]int{}
			for _, pkg := range output.Packages {
				if ids[pkg.ID] || !allowedDownloads[pkg.ID][pkg.DownloadLocation] || hasOrigins[pkg.ID] && pkg.SourceInfo == "" || pkg.FilesAnalyzed {
					t.Fatalf("invalid or duplicate package: %+v", pkg)
				}
				ids[pkg.ID] = true
				for _, ref := range pkg.ExternalRefs {
					if ref.Type == "purl" {
						purls[ref.Locator]++
					}
				}
			}
			for _, c := range doc.Components {
				if c.PURL != "" && purls[c.PURL] == 0 {
					t.Fatalf("missing PURL %s", c.PURL)
				}
				if c.PURLBasis != "" {
					found := false
					for _, pkg := range output.Packages {
						if pkg.Name == c.Name && strings.Contains(pkg.Comment, "Ravel PURL basis: "+c.PURLBasis+" (registry origin unverified)") {
							found = true
						}
					}
					if !found {
						t.Fatalf("missing SPDX PURL basis for %s", c.Name)
					}
				}
				if c.Context != "" {
					found := false
					for _, pkg := range output.Packages {
						context := "Ravel context: " + c.Context
						if pkg.Name == c.Name && (pkg.Comment == context || strings.HasPrefix(pkg.Comment, context+"; ")) {
							found = true
						}
					}
					if !found {
						t.Fatalf("missing SPDX context for %s", c.Name)
					}
				}
			}
			if name == "npm-v4-generated-12" {
				if len(output.Packages) != 2 || !strings.Contains(output.Packages[1].Comment, "Ravel patch:") || !strings.Contains(output.Packages[1].Comment, "Ravel base artifact hash:") || strings.Contains(string(spdxBytes), "\"checksums\"") {
					t.Fatal("SPDX lost npm patch context or treated base tarball hash as patched package checksum")
				}
			}
			checkSPDXLinks(t, spdxBytes, doc, -1)
			if (name == "npm-v3" || name == "npm-v1-optional" || name == "npm-v1-sources" || name == "bun-v2-private" || name == "bun-v2-git-url" || name == "cocoapods-git" || name == "pipenv-sources" || name == "pdm-sources" || name == "deno-remote-unlinked") && (strings.Contains(string(spdxBytes), "hidden") || strings.Contains(string(spdxBytes), "secret")) {
				t.Fatal("credential leaked into SPDX output")
			}
		})
	}
	const expectedFixtures = 287
	if count != expectedFixtures {
		t.Fatalf("unexpected SPDX fixture count: got %d, want %d", count, expectedFixtures)
	}
}

func TestSPDXReproducibleTimestampAndInvalidEpoch(t *testing.T) {
	fixture := filepath.Join("..", "testdata", "fixtures", "pub-basic")
	first := filepath.Join(t.TempDir(), "first.json")
	second := filepath.Join(t.TempDir(), "second.json")
	for _, path := range []string{first, second} {
		cmd := exec.Command(executable, "scan", fixture, "--format", "spdx-json", "--output", path)
		cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=1700000000")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("SPDX scan failed: %v: %s", err, out)
		}
	}
	a, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("fixed SOURCE_DATE_EPOCH did not produce identical SPDX documents")
	}
	invalid := filepath.Join(t.TempDir(), "invalid.json")
	cmd := exec.Command(executable, "scan", fixture, "--format", "spdx-json", "--output", invalid)
	cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=invalid")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "invalid SOURCE_DATE_EPOCH") {
		t.Fatalf("invalid SOURCE_DATE_EPOCH was accepted: %v: %s", err, out)
	}
	if _, err := os.Stat(invalid); !os.IsNotExist(err) {
		t.Fatal("invalid SOURCE_DATE_EPOCH wrote an SPDX document")
	}
}

// Check the complete set, including the direction, role and condition of
// each annotation. A bare count cannot detect a swap between two targets.
func checkSPDXLinks(t *testing.T, data []byte, doc model.Document, unconditional int) {
	t.Helper()
	var out struct {
		Packages []struct {
			SPDXID       string
			ExternalRefs []struct{ ReferenceType, ReferenceLocator string }
		}
		Relationships []struct{ SPDXElementID, RelatedSPDXElement, RelationshipType, Comment string }
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	purls := map[string][]string{}
	for _, p := range out.Packages {
		var refs []string
		for _, r := range p.ExternalRefs {
			if r.ReferenceType == "purl" {
				refs = append(refs, r.ReferenceLocator)
			}
		}
		if len(refs) == 0 {
			refs = []string{""}
		}
		purls[p.SPDXID] = append(purls[p.SPDXID], refs...)
	}
	ids := map[string]string{"root": "SPDXRef-Root"}
	for _, c := range doc.Components {
		hash := sha256.Sum256([]byte(c.ID))
		ids[c.ID] = "SPDXRef-Package-" + hex.EncodeToString(hash[:])
		checkOccurrencePURL(t, "SPDX", c.ID, c.PURL, purls[ids[c.ID]])
	}
	type link struct{ from, to, relation, kind, condition string }
	want := map[link]bool{}
	for _, e := range doc.Edges {
		if imageLockCorrelation(e) {
			continue
		}
		key := link{from: ids[e.From], to: ids[e.To], relation: "DEPENDS_ON"}
		if e.Condition != "" {
			key.relation, key.kind, key.condition = "OTHER", e.Kind, e.Condition
		} else if e.Kind == "observed" || e.Kind == "contains" {
			key.relation = "CONTAINS"
		}
		want[key] = true
	}
	n := 0
	for _, r := range out.Relationships {
		key := link{from: r.SPDXElementID, to: r.RelatedSPDXElement, relation: r.RelationshipType}
		if key.relation == "OTHER" {
			value, ok := strings.CutPrefix(r.Comment, "ravel:conditionalEdge=")
			var detail struct{ Kind, Condition string }
			if !ok || json.Unmarshal([]byte(value), &detail) != nil || detail.Condition == "" {
				t.Fatalf("invalid conditional relationship: %+v", r)
			}
			key.kind, key.condition = detail.Kind, detail.Condition
		} else {
			n++
		}
		if key.from == "" || key.to == "" || !want[key] {
			t.Fatalf("unexpected SPDX relationship: %+v", key)
		}
		delete(want, key)
	}
	if len(want) != 0 || unconditional >= 0 && n != unconditional {
		t.Fatalf("missing SPDX relationships %v, unconditional count %d (expected %d)", want, n, unconditional)
	}
}

// Correlations have their own existing annotation format and are verified
// by the image lockfile integration tests.
func imageLockCorrelation(e model.Edge) bool {
	return e.Evidence.Method == "image-lockfile-correlation" && strings.Contains(e.Condition, "lockfile_installation=unverified")
}
