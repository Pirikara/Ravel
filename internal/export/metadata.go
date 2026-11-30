package export

import (
	"encoding/json"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
)

type organization struct {
	Name string   `json:"name"`
	URL  []string `json:"url,omitempty"`
}

type toolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

func cycloneDXMetadata(doc model.Document, root component) (any, error) {
	m, err := sbommeta.ForExport(doc)
	if err != nil {
		return nil, err
	}
	value := map[string]any{"component": root, "timestamp": m.Timestamp, "tools": map[string]any{"components": []toolComponent{{"application", m.Tool.Name, m.Tool.Version}}}}
	if len(m.Authors) > 0 {
		value["authors"] = m.Authors
	}
	if m.Organization != "" {
		value["manufacturer"] = organization{Name: m.Organization}
	}
	if len(m.Lifecycles) > 0 {
		phases := []map[string]string{}
		for _, phase := range m.Lifecycles {
			phases = append(phases, map[string]string{"phase": phase})
		}
		value["lifecycles"] = phases
	}
	data, _ := json.Marshal(m)
	value["properties"] = []property{{Name: "ravel:generation", Value: string(data)}}
	return value, nil
}

func applyCycloneDXEntities(c *component, supplier, manufacturer *model.EntityAssertion) {
	for _, item := range []struct {
		role   string
		entity *model.EntityAssertion
	}{{"supplier", supplier}, {"manufacturer", manufacturer}} {
		if item.entity == nil {
			continue
		}
		e := &organization{Name: item.entity.Name}
		if item.entity.URL != "" {
			e.URL = []string{item.entity.URL}
		}
		if item.role == "supplier" {
			c.Supplier = e
		} else {
			c.Manufacturer = e
		}
		data, _ := json.Marshal(item.entity)
		c.Properties = append(c.Properties, property{Name: "ravel:" + item.role + "Assertion", Value: string(data)})
	}
}

func applySPDXEntities(c *spdxPackage, supplier, manufacturer *model.EntityAssertion) {
	if supplier != nil {
		c.Supplier = "Organization: " + supplier.Name
	}
	// SPDX originator has a distinct meaning. Preserve a manufacturer
	// declaration as metadata rather than silently changing its role.
	for _, item := range []struct {
		role   string
		entity *model.EntityAssertion
	}{{"supplier", supplier}, {"manufacturer", manufacturer}} {
		if item.entity == nil {
			continue
		}
		data, _ := json.Marshal(item.entity)
		if c.Comment != "" {
			c.Comment += "; "
		}
		c.Comment += "Ravel " + item.role + " assertion: " + string(data)
	}
}
