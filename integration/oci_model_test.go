package integration_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/oci"
	"github.com/Pirikara/Ravel/internal/export"
	"github.com/Pirikara/Ravel/internal/model"
)

// Reuse one content-addressed blob directory, replacing the index for each
// assignment. Report completed checks only, including on early failure.
func runImageModel(t *testing.T, name string, count int, columns []string, variants []string, check func(layout string, index int, row, variant string) error) {
	t.Helper()
	passed, current := 0, "table"
	defer func() {
		t.Logf("OCI_MODEL completed=%d total=%d case=%s", passed, count*len(variants), current)
	}()
	data, err := os.ReadFile(filepath.Join("..", "scripts", "imagemodel", "testdata", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(rows) != count {
		t.Fatalf("%s: got %d rows, want %d", name, len(rows), count)
	}
	for i, row := range rows {
		if len(row) != len(columns) {
			t.Fatalf("%s row %d: bad width %q", name, i, row)
		}
		for j, alphabet := range columns {
			if !strings.ContainsRune(alphabet, rune(row[j])) {
				t.Fatalf("%s row %d column %d: invalid value %q", name, i, j, row[j])
			}
		}
	}
	layout := ociTestLayout(t)
	for _, variant := range variants {
		for i, row := range rows {
			current = fmt.Sprintf("%s/%d", variant, i)
			if err := check(layout, i, row, variant); err != nil {
				t.Fatalf("OCI model %s: %v", current, err)
			}
			passed++
		}
	}
	current = "done"
}

func modelImage(t *testing.T, layout string, layers ...ociTestLayer) (model.Document, error) {
	t.Helper()
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", layers))
	return oci.Collect(layout, "demo", "linux/amd64")
}

// Decode the public wire formats independently of the exporter structs.
type imageCDX struct {
	Metadata struct {
		Component struct {
			Ref string `json:"bom-ref"`
		}
	}
	Components []struct {
		Ref        string `json:"bom-ref"`
		PURL       string
		Properties []struct{ Name, Value string }
	}
	Dependencies []struct {
		Ref       string
		DependsOn []string
	}
}
type imageSPDX struct {
	DocumentDescribes []string
	Packages          []struct {
		SPDXID, Comment string
		ExternalRefs    []struct{ ReferenceType, ReferenceLocator string }
	}
	Relationships []struct{ SPDXElementID, RelationshipType, RelatedSPDXElement, Comment string }
}

func modelExports(doc model.Document) (cdx imageCDX, spdx imageSPDX, err error) {
	a, err := export.CycloneDX(doc)
	if err != nil {
		return
	}
	if err = compareImageFacts(doc, "cyclonedx-json", a); err != nil {
		return
	}
	if err = json.Unmarshal(a, &cdx); err != nil {
		return
	}
	b, err := export.SPDX23(doc)
	if err != nil {
		return
	}
	if err = compareImageFacts(doc, "spdx-json", b); err != nil {
		return
	}
	err = json.Unmarshal(b, &spdx)
	return
}

func imageSPDXID(id string) string {
	return fmt.Sprintf("SPDXRef-Package-%x", sha256.Sum256([]byte(id)))
}
