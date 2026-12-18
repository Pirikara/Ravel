package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

// A number of collectors include the resolved version in an occurrence ID.
// Only pair unambiguous upgrades in the same input. Repeated names retain
// their native occurrence IDs, so unrelated instances are never zipped by order.
type packageSlot struct {
	path, collector, name, platform, context, location string
}

func uniquePackages(doc model.Document) map[packageSlot]*model.Component {
	index := map[packageSlot]*model.Component{}
	for i := range doc.Components {
		c := &doc.Components[i]
		if c.Kind != "package" || len(c.Evidence) == 0 || c.Evidence[0].InputPath == "" {
			continue
		}
		e := c.Evidence[0]
		key := packageSlot{path: e.InputPath, collector: e.Collector, name: c.Name, platform: c.Platform, context: c.Context}
		switch e.Collector {
		case "npm-lock", "npm-lock-v1", "bun-lock":
			key.location = e.Pointer
		}
		if _, exists := index[key]; exists {
			index[key] = nil
			continue
		}
		index[key] = c
	}
	return index
}

func alignRevisions(before, after model.Document) model.Document {
	left := uniquePackages(before)
	oldIDs, newIDs := map[string]bool{}, map[string]bool{}
	for _, c := range before.Components {
		oldIDs[c.ID] = true
	}
	for _, c := range after.Components {
		newIDs[c.ID] = true
	}
	rename := map[string]string{}
	for key, b := range uniquePackages(after) {
		a := left[key]
		if a != nil && b != nil && !newIDs[a.ID] && !oldIDs[b.ID] && a.Version != "" && b.Version != "" && a.Version != b.Version {
			rename[b.ID] = a.ID
		}
	}
	if len(rename) == 0 {
		return after
	}
	rewrite := func(id *string) {
		if mapped, ok := rename[*id]; ok {
			*id = mapped
		}
	}
	after.Components = slices.Clone(after.Components)
	after.Edges = slices.Clone(after.Edges)
	after.Origins = slices.Clone(after.Origins)
	after.Development = slices.Clone(after.Development)
	for i := range after.Components {
		rewrite(&after.Components[i].ID)
	}
	for i := range after.Edges {
		rewrite(&after.Edges[i].From)
		rewrite(&after.Edges[i].To)
	}
	for i := range after.Origins {
		rewrite(&after.Origins[i].Occurrence)
	}
	for i := range after.Development {
		rewrite(&after.Development[i].Occurrence)
	}
	return after
}

func CompareRevisions(before, after model.Document, revisions Revisions) Diff {
	after = alignRevisions(before, after)
	diff := Compare(before, after)
	diff.Revisions = &revisions
	// Include a readable endpoint for edges involving unchanged packages.
	labels := map[string]string{}
	for _, edges := range [][]model.Edge{diff.RemovedEdges, diff.AddedEdges} {
		for _, e := range edges {
			labels[e.From] = ""
			labels[e.To] = ""
		}
	}
	for _, origins := range [][]model.Origin{diff.RemovedOrigins, diff.AddedOrigins} {
		for _, o := range origins {
			labels[o.Occurrence] = ""
		}
	}
	for _, sources := range [][]model.Development{diff.RemovedDevelopment, diff.AddedDevelopment} {
		for _, s := range sources {
			labels[s.Occurrence] = ""
		}
	}
	delete(labels, "root")
	// Give a changed edge a readable version even when neither endpoint
	// is itself in the component diff. Preserve distinct placements.
	versions := map[string]string{}
	for _, change := range diff.ChangedComponents {
		if change.Before.Version != change.After.Version {
			versions[change.After.ID] = change.Before.Version + " -> " + change.After.Version
		}
	}
	byLabel := map[string][]string{}
	pointers := map[string]string{}
	for _, doc := range []model.Document{before, after} {
		for _, c := range doc.Components {
			if current, ok := labels[c.ID]; !ok || current != "" {
				continue
			}
			version := c.Version
			if v, ok := versions[c.ID]; ok {
				version = v
			}
			label := c.Name
			if version != "" {
				label += "@" + version
			}
			label += " [" + inputLabel(c) + "]"
			labels[c.ID] = label
			byLabel[label] = append(byLabel[label], c.ID)
			if len(c.Evidence) > 0 {
				pointers[c.ID] = c.Evidence[0].Pointer
			}
		}
	}
	for _, ids := range byLabel {
		if len(ids) < 2 {
			continue
		}
		counts := map[string]int{}
		for _, id := range ids {
			counts[pointers[id]]++
		}
		for _, id := range ids {
			suffix := pointers[id]
			if suffix == "" || counts[suffix] > 1 {
				suffix = id
			}
			labels[id] += " " + suffix
		}
	}
	diff.Endpoints = labels
	return diff
}

func inputLabel(c model.Component) string {
	if len(c.Evidence) == 0 {
		return c.ID
	}
	return strings.TrimPrefix(c.Evidence[0].InputPath, "./")
}

func revisionHeader(d Diff) []string {
	r := d.Revisions
	var lines []string
	if r.PullRequest != "" {
		lines = append(lines, r.PullRequest)
	}
	lines = append(lines, fmt.Sprintf("Comparing %.12s (merge base) to %.12s (head)", r.MergeBase, r.Head),
		fmt.Sprintf("Components: %d added, %d removed, %d changed", len(d.AddedComponents), len(d.RemovedComponents), len(d.ChangedComponents)))
	for i, coverage := range []model.Coverage{d.BeforeCoverage, d.AfterCoverage} {
		side := []string{"merge base", "head"}[i]
		for _, issue := range coverage.Issues {
			switch {
			case issue.Code == "no_static_inputs":
				lines = append(lines, "Warning: no supported static inputs at "+side)
			case strings.HasPrefix(issue.Code, "collector_skipped_") || strings.HasPrefix(issue.Code, "git_lfs_") || issue.Code == "git_submodules_not_scanned":
				lines = append(lines, strings.TrimSpace("Warning: "+side+" "+issue.Code+" "+issue.Name+" "+issue.Scope))
			}
		}
	}
	return lines
}
