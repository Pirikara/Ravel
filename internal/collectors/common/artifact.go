package common

import (
	"errors"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

// AppendArtifact imports package occurrences and their evidence into a deployment graph.
func AppendArtifact(doc *model.Document, input model.Document, parentID, reference, context string) error {
	ids := map[string]string{"root": parentID}
	for _, c := range input.Components {
		if c.ID == "" || c.ID == "root" || ids[c.ID] != "" {
			return errors.New("invalid artifact component identity")
		}
		ids[c.ID] = parentID + ":" + ID(c.ID)
	}
	// Verify every relationship before changing the deployment document.
	for _, e := range input.Edges {
		if ids[e.From] == "" || ids[e.To] == "" {
			return errors.New("artifact dependency references an unknown component")
		}
	}
	for _, o := range input.Origins {
		if ids[o.Occurrence] == "" {
			return errors.New("artifact origin references an unknown component")
		}
	}
	for _, d := range input.Development {
		if ids[d.Occurrence] == "" {
			return errors.New("artifact development record references an unknown component")
		}
	}
	for _, c := range input.Components {
		c.ID = ids[c.ID]
		c.Context = strings.TrimSpace(c.Context + " " + context)
		doc.Components = append(doc.Components, c)
	}
	for _, e := range input.Edges {
		if e.From == "root" && e.Condition == "" && (e.Kind == "installed" || e.Kind == "observed") {
			e.Kind = "contains"
		}
		e.From, e.To = ids[e.From], ids[e.To]
		doc.Edges = append(doc.Edges, e)
	}
	for _, o := range input.Origins {
		o.Occurrence = ids[o.Occurrence]
		doc.Origins = append(doc.Origins, o)
	}
	for _, d := range input.Development {
		d.Occurrence = ids[d.Occurrence]
		doc.Development = append(doc.Development, d)
	}
	for _, r := range input.Runtimes {
		r.Scope = reference + ":" + r.Scope
		doc.Runtimes = append(doc.Runtimes, r)
	}
	for _, t := range input.Tools {
		t.Scope = reference + ":" + t.Scope
		doc.Tools = append(doc.Tools, t)
	}
	doc.Sources = append(doc.Sources, reference)
	doc.Coverage.Inputs = append(doc.Coverage.Inputs, model.InputCoverage{Project: input.Project, Source: reference, Manager: input.Coverage.Manager, GraphState: input.Coverage.GraphState, OriginState: input.Coverage.OriginState, Packages: input.Coverage.Packages, Edges: input.Coverage.Edges, Issues: input.Coverage.Issues})
	for _, issue := range input.Coverage.Issues {
		issue.Scope = reference + ":" + issue.Scope
		doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
	}
	if input.Coverage.GraphState != "complete_for_scope" {
		doc.Coverage.GraphState = "partial"
	}
	if input.Coverage.OriginState != "complete_for_scope" {
		doc.Coverage.OriginState = "partial"
	}
	return nil
}
