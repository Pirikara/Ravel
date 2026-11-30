package sbommeta

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

func declaration(t *testing.T, text string) *Declarations {
	t.Helper()
	file := filepath.Join(t.TempDir(), "metadata.json")
	if err := os.WriteFile(file, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := ReadDeclarations(file)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestStampPreservesAnalysisAndHistory(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	doc := common.NewDocument("package-lock.json", "sample", "npm", nil)
	if doc.Metadata.Timestamp != "" || doc.Metadata.Tool.Name != "" {
		t.Fatal("analysis contains generation identity")
	}
	if err := Stamp(&doc, "v0.1.3", "scan", nil, model.Contact{Name: "Alice"}, "Example"); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Timestamp != "2023-11-14T22:13:20Z" || doc.Metadata.Tool.Version != "v0.1.3" || !reflect.DeepEqual(doc.Metadata.Lifecycles, []string{"pre-build"}) {
		t.Fatalf("metadata: %+v", doc.Metadata)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "1700000001")
	if err := Stamp(&doc, "v0.1.4", "enrich", nil, model.Contact{}, ""); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Timestamp != "2023-11-14T22:13:21Z" || len(doc.Metadata.Authors) != 0 || doc.Metadata.Organization != "" || len(doc.Metadata.Previous) != 1 || doc.Metadata.Previous[0].Authors[0].Name != "Alice" {
		t.Fatalf("restamped: %+v", doc.Metadata)
	}
}

func TestDeclarationsExactSubjectsAndEvidence(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	d := declaration(t, `{"schemaVersion":"1","authors":[{"name":"Alice","email":"alice@example.test"}],"organization":"Build Co","components":[{"ref":"root","supplier":{"name":"Distributor"},"manufacturer":{"name":"Maker","url":"https://example.test"}},{"ref":"pkg:npm/one@1.0.0?repository_url=https://packages.example.test","supplier":{"name":"Private Supplier"}},{"ref":"third","manufacturer":{"name":"Third Maker"}}]}`)
	doc := common.NewDocument("package-lock.json", "scope", "npm", nil)
	purl := "pkg:npm/one@1.0.0?repository_url=https://packages.example.test"
	doc.Components = []model.Component{{ID: "first", PURL: purl}, {ID: "second", PURL: purl}, {ID: "third", PURL: "pkg:npm/one@1.0.0"}}
	original := doc
	if err := Stamp(&doc, "v1", "scan", d, model.Contact{}, ""); err != nil {
		t.Fatal(err)
	}
	if original.Root != nil || original.Components[0].Supplier != nil || original.Metadata.Timestamp != "" {
		t.Fatal("mutated shared analysis")
	}
	if doc.Root.Name != "scope" || doc.Root.Supplier.Name != "Distributor" || doc.Root.Manufacturer.Name != "Maker" || doc.Root.Evidence.Method != "scope-label" {
		t.Fatalf("root: %+v", doc.Root)
	}
	if doc.Components[0].Supplier.Name != "Private Supplier" || doc.Components[1].Supplier.Name != "Private Supplier" || doc.Components[2].Supplier != nil || doc.Components[2].Manufacturer.Name != "Third Maker" {
		t.Fatal("selectors did not preserve exact occurrence/PURL scope")
	}
	proof := doc.Components[0].Supplier.Evidence[0]
	sum := sha256.Sum256(d.data)
	if proof.InputDigest != "sha256:"+hex.EncodeToString(sum[:]) || proof.InputPath != d.file || proof.Pointer != "/components/1/supplier" || proof.Method != "operator-declaration" || doc.Components[0].Supplier.Basis != "operator_declared" {
		t.Fatalf("proof: %+v", proof)
	}
	if doc.Metadata.Organization != "Build Co" || doc.Metadata.Authors[0].Email != "alice@example.test" {
		t.Fatal("creator lost")
	}
}

func TestDeclarationsFailAtomically(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	for _, text := range []string{
		`{"schemaVersion":"1","components":[{"ref":"one","supplier":{"name":"A"}},{"ref":"missing","supplier":{"name":"A"}}]}`,
		`{"schemaVersion":"1","components":[{"ref":"one","supplier":{"name":"A"}},{"ref":"one","supplier":{"name":"B"}}]}`,
		`{"schemaVersion":"1","components":[{"ref":"pkg:npm/One@1","supplier":{"name":"A"}}]}`,
	} {
		doc := common.NewDocument("file", "scope", "npm", nil)
		doc.Components = []model.Component{{ID: "one", PURL: "pkg:npm/one@1"}}
		before, _ := json.Marshal(doc)
		if err := Stamp(&doc, "v1", "scan", declaration(t, text), model.Contact{}, ""); err == nil {
			t.Fatal("accepted unmatched/conflicting declaration")
		}
		after, _ := json.Marshal(doc)
		if string(before) != string(after) {
			t.Fatal("failed stamp mutated input")
		}
	}
}

func TestReadDeclarationsRejectsInvalidValues(t *testing.T) {
	for _, text := range []string{
		`null`, `{}`, `{"schemaVersion":"2"}`, `{"schemaVersion":"1","typo":true}`, `{"schemaVersion":"1"} {}`,
		`{"schemaVersion":"1","authors":[{"name":""}]}`,
		`{"schemaVersion":"1","authors":[{"name":"A","email":"A <a@example.test>"}]}`,
		`{"schemaVersion":"1","components":[{"ref":"root","supplier":{"name":"A","url":"https://u:p@example.test"}}]}`,
		`{"schemaVersion":"1","components":[{"ref":"root","supplier":{"name":"A","url":"https://example.test?token=x"}}]}`,
		`{"schemaVersion":"1","components":[{"ref":"root","supplier":{"name":"A\nB"}}]}`,
		strings.Repeat(" ", (1<<20)+1),
	} {
		file := filepath.Join(t.TempDir(), "metadata.json")
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDeclarations(file); err == nil {
			t.Fatalf("accepted %.100s", text)
		}
	}
}

func TestEpochAndExportTimestamp(t *testing.T) {
	for _, epoch := range []string{"", "invalid", "-1", "253402300800", "9223372036854775807"} {
		t.Setenv("SOURCE_DATE_EPOCH", epoch)
		if _, err := Now(); err == nil {
			t.Fatalf("accepted epoch %q", epoch)
		}
	}
	doc := model.Document{Metadata: &model.Metadata{Timestamp: "2026-11-30T10:00:00+09:00", Tool: model.ToolIdentity{Name: "Ravel", Version: "v1"}}}
	m, err := ForExport(doc)
	if err != nil || m.Timestamp != "2026-11-30T01:00:00Z" || doc.Metadata.Timestamp != "2026-11-30T10:00:00+09:00" {
		t.Fatalf("export timestamp: %+v %v", m, err)
	}
}
