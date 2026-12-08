package export

import (
	"fmt"
	"sort"

	"github.com/Pirikara/Ravel/internal/model"
)

// CycloneDX expresses physical containment using nested components. An image
// may be depended upon by several deployment containers, but its packages have
// one containing image and their bom-refs must occur exactly once.
func nestContainedComponents(root component, components []component, edges []model.Edge) (component, []component, error) {
	hasContainment := false
	for _, e := range edges {
		if e.Kind == "contains" && e.Condition == "" {
			hasContainment = true
			break
		}
	}
	if !hasContainment {
		return root, components, nil
	}
	children := map[string][]string{}
	parents := map[string]string{}
	byID := map[string]component{root.BomRef: root}
	for _, c := range components {
		if _, found := byID[c.BomRef]; found {
			return root, nil, fmt.Errorf("duplicate component ID %q", c.BomRef)
		}
		byID[c.BomRef] = c
	}
	for _, e := range edges {
		if e.Kind != "contains" || e.Condition != "" {
			continue
		}
		if _, found := byID[e.From]; !found {
			return root, nil, fmt.Errorf("containment references unknown component %q", e.From)
		}
		if _, found := byID[e.To]; !found {
			return root, nil, fmt.Errorf("containment references unknown component %q", e.To)
		}
		if e.To == root.BomRef {
			return root, nil, fmt.Errorf("root component cannot be contained")
		}
		if old, found := parents[e.To]; found {
			if old != e.From {
				return root, nil, fmt.Errorf("component %q has multiple containment parents", e.To)
			}
			continue
		}
		parents[e.To] = e.From
		children[e.From] = append(children[e.From], e.To)
	}
	if len(parents) == 0 {
		return root, components, nil
	}
	for id := range children {
		sort.Strings(children[id])
	}
	state := map[string]int{}
	var build func(string, int) (component, error)
	build = func(id string, depth int) (component, error) {
		if depth > 128 || state[id] == 1 {
			return component{}, fmt.Errorf("cyclic or excessively deep containment")
		}
		state[id] = 1
		c := byID[id]
		for _, child := range children[id] {
			item, err := build(child, depth+1)
			if err != nil {
				return component{}, err
			}
			c.Components = append(c.Components, item)
		}
		state[id] = 2
		return c, nil
	}
	root, err := build(root.BomRef, 0)
	if err != nil {
		return root, nil, err
	}
	out := []component{}
	for _, c := range components {
		if parents[c.BomRef] != "" {
			continue
		}
		item, err := build(c.BomRef, 0)
		if err != nil {
			return root, nil, err
		}
		out = append(out, item)
	}
	if len(state) != len(byID) {
		return root, nil, fmt.Errorf("disconnected containment cycle")
	}
	return root, out, nil
}
