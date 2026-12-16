package gradle

import (
	"encoding/json"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/scripts/graphmodel"
)

func TestResolvedGraphModel(t *testing.T) {
	spec := graphmodel.Contract{Prefix: "example:"}
	graphmodel.Run(t, graphmodel.Rooted, spec, func(g graphmodel.Graph) (model.Document, error) {
		var nodes []map[string]any
		for v := range g {
			kind := "module"
			if v == 0 {
				kind = "project"
			}
			name := graphmodel.Name(v)
			nodes = append(nodes, map[string]any{"id": name, "name": name, "group": "example", "version": "1.0.0",
				"kind": kind, "dependencies": g.Targets(v), "variantCount": 1})
		}
		data, err := json.Marshal(map[string]any{"root": "root", "configuration": "runtimeClasspath", "nodes": nodes})
		if err != nil {
			t.Fatal(err)
		}
		return collectGraph("build.gradle", "root", "runtimeClasspath", data)
	})
}
