package export

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/Pirikara/Ravel/internal/model"
)

const conditionalEdgeName = "ravel:conditionalEdge"

// The owner is the enclosing component or SPDX relationship source. SPDX
// already has a target field. Keep paths and other evidence in Ravel JSON.
type conditionalEdge struct {
	To        string `json:"to,omitempty"`
	Kind      string `json:"kind"`
	Condition string `json:"condition"`
}

func conditionalValue(e model.Edge, target string) string {
	data, _ := json.Marshal(conditionalEdge{target, e.Kind, e.Condition})
	return string(data)
}

type composition struct {
	Aggregate    string   `json:"aggregate"`
	Dependencies []string `json:"dependencies"`
}

// Attach conditional edges before physical containment moves components.
// An incomplete dependency composition also warns readers that ignore custom
// properties. Image lock correlations have their own evidence annotations.
func annotateConditionalEdges(doc model.Document, root *component, out *bom) (map[string]bool, error) {
	var byID map[string]*component
	var values map[string][]string
	for _, e := range doc.Edges {
		if e.Condition == "" || isImageLockEdge(e) {
			continue
		}
		if byID == nil {
			byID = map[string]*component{root.BomRef: root}
			for i := range out.Components {
				c := &out.Components[i]
				if c.BomRef == "" || byID[c.BomRef] != nil {
					return nil, fmt.Errorf("invalid or duplicate component ID %q", c.BomRef)
				}
				byID[c.BomRef] = c
			}
			values = make(map[string][]string)
		}
		if byID[e.From] == nil || byID[e.To] == nil {
			return nil, fmt.Errorf("conditional edge references unknown component: %q -> %q", e.From, e.To)
		}
		values[e.From] = append(values[e.From], conditionalValue(e, e.To))
	}
	if len(values) == 0 {
		return nil, nil
	}
	owners := make(map[string]bool, len(values))
	refs := make([]string, 0, len(values))
	for id, items := range values {
		c := byID[id]
		slices.Sort(items)
		for _, item := range slices.Compact(items) {
			c.Properties = append(c.Properties, property{Name: conditionalEdgeName, Value: item})
		}
		owners[id] = true
		refs = append(refs, id)
	}
	slices.Sort(refs)
	out.Compositions = []composition{{Aggregate: "incomplete", Dependencies: refs}}
	return owners, nil
}
