package integration_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/export"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbomschema"
)

// Reuse the actual scored scans. This measures conversion fidelity separately
// from the correctness of the native graph against the corpus expectations.
func TestBenchmarkExports(t *testing.T) {
	dir := os.Getenv("RAVEL_BENCHMARK_RESULTS_DIR")
	if dir == "" {
		t.Skip("requires benchmark results")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	type capture struct {
		Digest string `json:"stdout_sha256"`
	}
	var results struct {
		Cases []struct {
			ID    string
			Scan  capture
			Tools map[string]struct {
				State string `json:"execution_state"`
				Scan  capture
			}
		}
	}
	if err := json.Unmarshal(raw, &results); err != nil || len(results.Cases) == 0 {
		t.Fatalf("invalid or empty benchmark results: %v", err)
	}
	outputDir := os.Getenv("RAVEL_BENCHMARK_EXPORTS_DIR")
	exported, withConditions, declarations, identifiers := 0, 0, 0, 0
	for _, row := range results.Cases {
		t.Run(row.ID, func(t *testing.T) {
			if row.ID == "." || !filepath.IsLocal(row.ID) || filepath.Base(row.ID) != row.ID {
				t.Fatal("invalid case ID")
			}
			data, err := os.ReadFile(filepath.Join(dir, row.ID, "ravel.json"))
			if err != nil {
				t.Fatal(err)
			}
			recorded := row.Scan.Digest
			if row.Tools != nil {
				tool := row.Tools["ravel"]
				if tool.State != "completed" {
					t.Fatal("comparison capture is not complete")
				}
				recorded = tool.Scan.Digest
			}
			digest := sha256.Sum256(data)
			if hex.EncodeToString(digest[:]) != recorded {
				t.Fatal("scan digest mismatch")
			}
			var doc model.Document
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			checkID := func(raw string) {
				if raw != "" {
					checkCanonicalPURL(t, raw)
					identifiers++
				}
			}
			for _, c := range doc.Components {
				checkID(c.PURL)
			}
			for _, group := range [][]model.VersionRequirement{doc.Runtimes, doc.Tools} {
				for _, item := range group {
					checkID(item.PURL)
				}
			}
			count := 0
			for _, e := range doc.Edges {
				if e.Condition != "" && !imageLockCorrelation(e) {
					count++
				}
			}
			if count > 0 {
				withConditions++
				declarations += count
			}
			losses := make(map[string][]export.Loss)
			for _, format := range []struct {
				name   string
				encode func(model.Document) ([]byte, error)
			}{{"cyclonedx-json", export.CycloneDX}, {"spdx-json", export.SPDX23}} {
				out, err := format.encode(doc)
				if err != nil {
					t.Fatal(err)
				}
				var tree any
				if err := json.Unmarshal(out, &tree); err != nil {
					t.Fatal(err)
				}
				if err := sbomschema.Validate(format.name, tree); err != nil {
					t.Fatalf("%s: %v", format.name, err)
				}
				if doc.Coverage.Manager == "oci" {
					if err := compareImageFacts(doc, format.name, out); err != nil {
						t.Fatal(err)
					}
				}
				if format.name == "cyclonedx-json" {
					checkCycloneDXLinks(t, out, doc)
				} else {
					checkSPDXLinks(t, out, doc, -1)
				}
				if outputDir != "" {
					saveBenchmarkExport(t, outputDir, row.ID, format.name+".json", out)
					losses[format.name] = export.Losses(doc, format.name)
				}
			}
			exported++
			if outputDir != "" {
				data, err := json.MarshalIndent(struct {
					NativeSHA256 string                   `json:"native_sha256"`
					Formats      map[string][]export.Loss `json:"formats"`
				}{recorded, losses}, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				saveBenchmarkExport(t, outputDir, row.ID, "ravel-losses.json", append(data, '\n'))
			}
		})
	}
	if !t.Failed() && exported > 0 {
		msg := fmt.Sprintf("CycloneDX 1.7・SPDX 2.3 のスキーマ、依存関係、部品ごとの PURL を %d 件で照合しました。うち %d 件に条件付きの宣言が計 %d 本ありました。", exported, withConditions, declarations)
		msg += fmt.Sprintf(" Ravel JSON の PURL %d 件は読み取りと再出力で同じ表記になりました。", identifiers)
		t.Log(msg)
		reportDir := dir
		if outputDir != "" {
			reportDir = outputDir
		}
		if err := os.WriteFile(filepath.Join(reportDir, "exports.md"), []byte(msg+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func saveBenchmarkExport(t *testing.T, outputDir, caseID, name string, data []byte) {
	t.Helper()
	dir := filepath.Join(outputDir, caseID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A condition on an existing unconditional pair must survive separately.
func checkCycloneDXLinks(t *testing.T, data []byte, doc model.Document) {
	t.Helper()
	type link struct{ From, To, Kind, Condition string }
	want := map[link]bool{}
	for _, e := range doc.Edges {
		if imageLockCorrelation(e) {
			continue
		}
		if e.Condition != "" {
			want[link{e.From, e.To, e.Kind, e.Condition}] = true
		} else if e.Kind == "contains" {
			want[link{From: e.From, To: e.To, Kind: "contains"}] = true
		} else if e.Kind != "observed" {
			want[link{From: e.From, To: e.To}] = true
		}
	}
	check := func(key link) {
		if !want[key] {
			t.Fatalf("unexpected CycloneDX link: %+v", key)
		}
		delete(want, key)
	}
	type component struct {
		Ref        string `json:"bom-ref"`
		PURL       string
		Properties []struct{ Name, Value string }
		Components []component
	}
	var bom struct {
		Metadata     struct{ Component component }
		Components   []component
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	for _, d := range bom.Dependencies {
		for _, to := range d.DependsOn {
			check(link{From: d.Ref, To: to})
		}
	}
	purls := map[string][]string{}
	queue := append(bom.Components, bom.Metadata.Component)
	for len(queue) > 0 {
		c := queue[0]
		queue = append(queue[1:], c.Components...)
		for _, child := range c.Components {
			check(link{From: c.Ref, To: child.Ref, Kind: "contains"})
		}
		purls[c.Ref] = append(purls[c.Ref], c.PURL)
		for _, p := range c.Properties {
			if p.Name != "ravel:conditionalEdge" {
				continue
			}
			var detail struct{ To, Kind, Condition string }
			if json.Unmarshal([]byte(p.Value), &detail) != nil || detail.Condition == "" {
				t.Fatal("invalid conditional edge", p)
			}
			check(link{c.Ref, detail.To, detail.Kind, detail.Condition})
		}
	}
	for _, c := range doc.Components {
		checkOccurrencePURL(t, "CycloneDX", c.ID, c.PURL, purls[c.ID])
	}
	for missing := range want {
		t.Fatalf("missing CycloneDX link: %+v", missing)
	}
}

// A missing component, multiple references, or a PURL moved to another
// occurrence must fail even when the set of PURL strings is unchanged.
func checkOccurrencePURL(t *testing.T, format, id, want string, got []string) {
	t.Helper()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("%s component %s: want PURL %q, got %q", format, id, want, got)
	}
}
