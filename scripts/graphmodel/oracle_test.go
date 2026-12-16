package graphmodel

import (
	"slices"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// Check both exporters independently of the Go edge selection in nativeFacts.
// The two occurrences deliberately have identical coordinates and PURLs.
func TestExportOracle(t *testing.T) {
	table := readTable(t, "export2", 2, 12, 4)
	ids := [...]string{"root", "left", "right"}
	spdx := [...]string{"SPDXRef-Root", spdxID(ids[1]), spdxID(ids[2])}
	base := common.NewDocument("graph", "app", "synthetic", nil)
	for _, id := range ids[1:] {
		base.Components = append(base.Components, model.Component{
			ID: id, Kind: "package", Name: "shared", Version: "1.0.0", PURL: "pkg:npm/shared@1.0.0",
		})
	}
	const orders = 2
	for mask, expected := range table.values {
		doc := base
		wantCDX, wantSPDX := nativeFacts(base, false), nativeFacts(base, true)
		for i, e := range table.layout {
			// Two unconditional roles with an optional declaration in between.
			roles := [...]string{"depends_on", "optional", "pre_depends_on"}
			if e.from == 0 {
				roles = [...]string{"direct", "optional", "direct_dev"}
			}
			for j, role := range roles {
				if mask&(1<<(3*i+j)) == 0 {
					continue
				}
				edge := model.Edge{From: ids[e.from], To: ids[e.to], Kind: role}
				if role == "optional" {
					edge.Condition = "optional"
					wantCDX.add("conditional", ids[e.from], ids[e.to], "optional", "optional")
					wantSPDX.add("conditional", spdx[e.from], spdx[e.to], "optional", "optional")
					doc.Coverage.GraphState = "partial"
				}
				doc.Edges = append(doc.Edges, edge)
			}
			if expected&(1<<i) != 0 {
				wantCDX.add("edge", ids[e.from], ids[e.to])
				wantSPDX.add("edge", spdx[e.from], spdx[e.to])
			}
		}
		for order := range orders {
			if order == 1 {
				slices.Reverse(doc.Edges)
			}
			checkCycloneDX(t, mask, doc, false, wantCDX)
			checkSPDX(t, mask, doc, false, wantSPDX)
		}
	}
	t.Logf("export assignments=%d orders=%d", len(table.values), orders)
	recordResult(t, map[string]int{"assignments": len(table.values), "orders": orders})
}
