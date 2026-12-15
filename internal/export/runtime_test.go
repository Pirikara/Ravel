package export

import (
	"slices"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestLossesCountRuntimeEvidenceByFormat(t *testing.T) {
	doc := model.Document{
		Source: "go.mod", Sources: []string{"app/go.mod", "go.sum"},
		Runtimes: []model.RuntimeRequirement{
			{Evidence: model.Evidence{Collector: "go", InputPath: "go.mod"}},
			{Evidence: model.Evidence{Collector: "go", InputPath: "go.mod"}},
			{Evidence: model.Evidence{Collector: "go", InputPath: "app/go.mod"}},
		},
	}
	cdx := Losses(doc, "cyclonedx-json")
	if !slices.Equal(cdx, []Loss{{"source_paths_omitted", 1}}) {
		t.Fatalf("unexpected CycloneDX losses: %+v", cdx)
	}
	spdx := Losses(doc, "spdx-json")
	if !slices.Contains(spdx, Loss{"source_paths_omitted", 3}) || !slices.Contains(spdx, Loss{"evidence_records_omitted", 3}) {
		t.Fatalf("unexpected SPDX losses: %+v", spdx)
	}
}
