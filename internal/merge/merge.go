package merge

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

// Documents combines explicit Ravel scans without asserting package identity
// across input scopes. Every input occurrence receives a distinct ID.
func Documents(project string, inputs []model.Document) (model.Document, error) {
	if project == "" || len(inputs) < 2 {
		return model.Document{}, fmt.Errorf("merge requires a project name and at least two inputs")
	}
	return combine(project, inputs, false)
}

// Snapshot scopes occurrences by input even for a single input. Git comparisons
// need stable IDs when a revision adds or removes a second project.
func Snapshot(project string, inputs []model.Document) (model.Document, error) {
	if project == "" || len(inputs) == 0 {
		return model.Document{}, fmt.Errorf("snapshot requires a project and at least one input")
	}
	return combine(project, inputs, true)
}

func combine(project string, inputs []model.Document, fromCollectors bool) (model.Document, error) {
	doc := common.NewDocument("merged", project, "multi", nil)
	doc.Sources = []string{}
	doc.Coverage.Inputs = []model.InputCoverage{}
	seenScopes := map[[3]string]bool{}
	seenSources := map[string]bool{}
	seenIDs := map[string]bool{"root": true}
	var graph, origins coverageSummary
	for index, input := range inputs {
		if doc.Metadata == nil {
			doc.Metadata = &model.Metadata{}
		}
		if input.Metadata != nil {
			doc.Metadata.Lifecycles = append(doc.Metadata.Lifecycles, input.Metadata.Lifecycles...)
		}
		doc.Metadata.Previous = append(doc.Metadata.Previous, model.CreationHistory(input)...)
		if input.SchemaVersion != "0.1" {
			return model.Document{}, fmt.Errorf("input %d has unsupported Ravel JSON schema", index)
		}
		scopes := []model.InputCoverage{{
			Project: input.Project, Source: input.Source, Manager: input.Coverage.Manager,
			GraphState: input.Coverage.GraphState, OriginState: input.Coverage.OriginState,
			Packages: input.Coverage.Packages, Edges: input.Coverage.Edges, Issues: input.Coverage.Issues,
		}}
		if input.Coverage.Manager == "multi" && len(input.Coverage.Inputs) > 0 {
			scopes = input.Coverage.Inputs
		}
		hasGitHubActions := false
		for _, item := range scopes {
			hasGitHubActions = hasGitHubActions || item.Manager == "github-actions"
			scope := [3]string{item.Manager, item.Project, item.Source}
			graph.include(item.GraphState)
			origins.include(item.OriginState)
			if seenScopes[scope] {
				return model.Document{}, fmt.Errorf("duplicate input scope: %s (%s)", item.Project, item.Manager)
			}
			seenScopes[scope] = true
			if !seenSources[item.Source] {
				seenSources[item.Source] = true
				doc.Sources = append(doc.Sources, item.Source)
			}
			doc.Coverage.Inputs = append(doc.Coverage.Inputs, item)
		}
		for _, source := range input.Sources {
			if source != "" && !seenSources[source] {
				seenSources[source] = true
				doc.Sources = append(doc.Sources, source)
			}
		}
		doc.InputSnapshots = append(doc.InputSnapshots, input.InputSnapshots...)
		doc.Git = append(doc.Git, input.Git...)
		// Nested inputs can report a gap either in a leaf or at the merge itself.
		graph.include(input.Coverage.GraphState)
		origins.include(input.Coverage.OriginState)
		ids := map[string]string{"root": "root"}
		if input.Root != nil && input.Root.Name != "" {
			id := occurrenceID(input, "root")
			if seenIDs[id] {
				return model.Document{}, fmt.Errorf("input %d has a conflicting merged occurrence ID; regenerate merged inputs with the current version", index)
			}
			seenIDs[id] = true
			ids["root"] = id
			doc.Components = append(doc.Components, model.Component{
				ID: id, Kind: "application", Name: input.Root.Name, Version: input.Root.Version,
				Evidence: []model.Evidence{input.Root.Evidence},
				Licenses: input.Root.Licenses,
				Supplier: input.Root.Supplier, Manufacturer: input.Root.Manufacturer,
			})
			doc.Edges = append(doc.Edges, model.Edge{From: "root", To: id, Kind: "direct", Evidence: input.Root.Evidence})
		}
		componentNames := map[string]string{}
		componentVersions := map[string]string{}
		for _, component := range input.Components {
			if component.ID == "" || component.ID == "root" {
				return model.Document{}, fmt.Errorf("input %d has invalid component ID", index)
			}
			if _, exists := ids[component.ID]; exists {
				return model.Document{}, fmt.Errorf("input %d has duplicate component ID %q", index, component.ID)
			}
			id := occurrenceID(input, component.ID)
			if seenIDs[id] {
				return model.Document{}, fmt.Errorf("input %d has a conflicting merged occurrence ID; regenerate merged inputs with the current version", index)
			}
			seenIDs[id] = true
			ids[component.ID] = id
			componentNames[component.ID] = component.Name
			componentVersions[component.ID] = component.Version
			component.ID = id
			doc.Components = append(doc.Components, component)
		}
		// Keep the original per-input diagnostics in Coverage.Inputs, but
		// bind document-level occurrence references to the merged IDs.
		for _, issue := range input.Coverage.Issues {
			if id, ok := ids[issue.Name]; ok && issue.Name != "root" {
				issue.Name = id
			}
			if id, ok := ids[issue.Scope]; ok && issue.Scope != "root" {
				issue.Scope = id
			} else if issue.Scope == "" {
				issue.Scope = input.Source
			}
			doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
		}
		for _, edge := range input.Edges {
			from, fromOK := ids[edge.From]
			to, toOK := ids[edge.To]
			if !fromOK || !toOK {
				return model.Document{}, fmt.Errorf("input %d has dangling dependency", index)
			}
			edge.From, edge.To = from, to
			doc.Edges = append(doc.Edges, edge)
		}
		for _, origin := range input.Origins {
			id, ok := ids[origin.Occurrence]
			if !ok || id == "root" {
				return model.Document{}, fmt.Errorf("input %d has dangling origin", index)
			}
			if origin.SafeURL != "" && common.CleanOriginURL(origin, model.Component{}) != origin.SafeURL &&
				!(hasGitHubActions && safeurl.IsGitHubActionsRepository(origin.SafeURL, componentNames[origin.Occurrence])) &&
				safeurl.CleanNpmTarball(origin.SafeURL, componentNames[origin.Occurrence], componentVersions[origin.Occurrence]) != origin.SafeURL &&
				!(fromCollectors && input.Coverage.Manager == "npm" && origin.Kind == "download_url" &&
					safeurl.CleanNpmArtifact(origin.SafeURL, componentNames[origin.Occurrence], componentVersions[origin.Occurrence]) == origin.SafeURL) {
				return model.Document{}, fmt.Errorf("input %d has unsafe origin URL", index)
			}
			origin.Occurrence = id
			doc.Origins = append(doc.Origins, origin)
		}
		for _, source := range input.Development {
			id, ok := ids[source.Occurrence]
			if !ok || id == "root" {
				return model.Document{}, fmt.Errorf("input %d has dangling development source", index)
			}
			if source.SafeURL == "" || safeurl.Clean(source.SafeURL) != source.SafeURL &&
				!(hasGitHubActions && safeurl.IsGitHubActionsRepository(source.SafeURL, componentNames[source.Occurrence])) {
				return model.Document{}, fmt.Errorf("input %d has unsafe development URL", index)
			}
			source.Occurrence = id
			doc.Development = append(doc.Development, source)
		}
		for _, declarations := range [][]model.VersionRequirement{input.Tools, input.Runtimes} {
			for _, declaration := range declarations {
				for _, source := range declaration.Sources {
					if source.SafeURL == "" || safeurl.Clean(source.SafeURL) != source.SafeURL {
						return model.Document{}, fmt.Errorf("input %d has unsafe declaration URL", index)
					}
				}
			}
		}
		doc.Tools = append(doc.Tools, input.Tools...)
		doc.Runtimes = append(doc.Runtimes, input.Runtimes...)
	}
	common.Finalize(&doc)
	if doc.Metadata != nil {
		slices.Sort(doc.Metadata.Lifecycles)
		doc.Metadata.Lifecycles = slices.Compact(doc.Metadata.Lifecycles)
	}
	// Finalize can discover new gaps, including conflicting PURL sources.
	doc.Coverage.GraphState = graph.state(doc.Coverage.GraphState)
	doc.Coverage.OriginState = origins.state(doc.Coverage.OriginState)
	return doc, nil
}

type coverageSummary struct {
	anyKnown, anyIncomplete bool
}

func (s *coverageSummary) include(state string) {
	s.anyKnown = s.anyKnown || state != "unknown"
	s.anyIncomplete = s.anyIncomplete || state != "complete_for_scope"
}

func (s coverageSummary) state(finalized string) string {
	if !s.anyKnown {
		return "unknown"
	}
	if s.anyIncomplete {
		return "partial"
	}
	return finalized
}

// An occurrence belongs to an input scope, not to its position in the merge.
// Include the same fields used to distinguish input scopes above, so identical
// packages in different projects/managers remain separate. JSON tuple encoding
// keeps source paths and names containing delimiters unambiguous.
func occurrenceID(input model.Document, originalID string) string {
	seed, _ := json.Marshal([4]string{input.Coverage.Manager, input.Project, input.Source, originalID})
	return "merge:" + common.ID(string(seed))
}
