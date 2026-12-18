package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
)

// Revisions pins the comparison endpoints selected by a three-dot Git diff.
type Revisions struct {
	PullRequest string `json:"pullRequest,omitempty"`
	Base        string `json:"base"`
	MergeBase   string `json:"mergeBase"`
	Head        string `json:"head"`
}

// Diff compares two Ravel documents by occurrence ID. Evidence file paths and
// digests are intentionally excluded from change detection.
type Diff struct {
	Endpoints          map[string]string          `json:"endpoints,omitempty"`
	Revisions          *Revisions                 `json:"revisions,omitempty"`
	AddedComponents    []model.Component          `json:"addedComponents"`
	RemovedComponents  []model.Component          `json:"removedComponents"`
	ChangedComponents  []ComponentChange          `json:"changedComponents"`
	AddedEdges         []model.Edge               `json:"addedEdges"`
	RemovedEdges       []model.Edge               `json:"removedEdges"`
	AddedOrigins       []model.Origin             `json:"addedOrigins"`
	RemovedOrigins     []model.Origin             `json:"removedOrigins"`
	AddedDevelopment   []model.Development        `json:"addedDevelopment"`
	RemovedDevelopment []model.Development        `json:"removedDevelopment"`
	RootChange         *RootChange                `json:"rootChange,omitempty"`
	AddedTools         []model.VersionRequirement `json:"addedTools,omitempty"`
	RemovedTools       []model.VersionRequirement `json:"removedTools,omitempty"`
	AddedRuntimes      []model.VersionRequirement `json:"addedRuntimes"`
	RemovedRuntimes    []model.VersionRequirement `json:"removedRuntimes"`
	BeforeCoverage     model.Coverage             `json:"beforeCoverage"`
	AfterCoverage      model.Coverage             `json:"afterCoverage"`
}

type ComponentChange struct {
	Before model.Component `json:"before"`
	After  model.Component `json:"after"`
}

type RootChange struct {
	Before *model.ProjectIdentity `json:"before"`
	After  *model.ProjectIdentity `json:"after"`
}

func Compare(before, after model.Document) Diff {
	result := Diff{
		AddedComponents: []model.Component{}, RemovedComponents: []model.Component{}, ChangedComponents: []ComponentChange{},
		AddedEdges: []model.Edge{}, RemovedEdges: []model.Edge{}, AddedOrigins: []model.Origin{}, RemovedOrigins: []model.Origin{}, AddedDevelopment: []model.Development{}, RemovedDevelopment: []model.Development{},

		BeforeCoverage: before.Coverage, AfterCoverage: after.Coverage,
	}
	if !sameRoot(before.Root, after.Root) {
		result.RootChange = &RootChange{Before: before.Root, After: after.Root}
	}
	result.AddedRuntimes, result.RemovedRuntimes = compareRequirements(before.Runtimes, after.Runtimes)
	result.AddedTools, result.RemovedTools = compareRequirements(before.Tools, after.Tools)
	previous := make(map[string]model.Component, len(before.Components))
	current := make(map[string]model.Component, len(after.Components))
	for _, component := range before.Components {
		previous[component.ID] = component
	}
	for _, component := range after.Components {
		current[component.ID] = component
	}
	for id, component := range previous {
		next, ok := current[id]
		if !ok {
			result.RemovedComponents = append(result.RemovedComponents, component)
		} else if !sameComponent(component, next) {
			result.ChangedComponents = append(result.ChangedComponents, ComponentChange{Before: component, After: next})
		}
	}
	for id, component := range current {
		if _, ok := previous[id]; !ok {
			result.AddedComponents = append(result.AddedComponents, component)
		}
	}
	sort.Slice(result.AddedComponents, func(i, j int) bool { return result.AddedComponents[i].ID < result.AddedComponents[j].ID })
	sort.Slice(result.RemovedComponents, func(i, j int) bool { return result.RemovedComponents[i].ID < result.RemovedComponents[j].ID })
	sort.Slice(result.ChangedComponents, func(i, j int) bool {
		return result.ChangedComponents[i].Before.ID < result.ChangedComponents[j].Before.ID
	})
	beforeEdges := make(map[string]model.Edge, len(before.Edges))
	afterEdges := make(map[string]model.Edge, len(after.Edges))
	for _, edge := range before.Edges {
		beforeEdges[edgeKey(edge)] = edge
	}
	for _, edge := range after.Edges {
		afterEdges[edgeKey(edge)] = edge
	}
	for key, edge := range beforeEdges {
		if _, ok := afterEdges[key]; !ok {
			result.RemovedEdges = append(result.RemovedEdges, edge)
		}
	}
	for key, edge := range afterEdges {
		if _, ok := beforeEdges[key]; !ok {
			result.AddedEdges = append(result.AddedEdges, edge)
		}
	}
	sort.Slice(result.AddedEdges, func(i, j int) bool { return edgeKey(result.AddedEdges[i]) < edgeKey(result.AddedEdges[j]) })
	sort.Slice(result.RemovedEdges, func(i, j int) bool { return edgeKey(result.RemovedEdges[i]) < edgeKey(result.RemovedEdges[j]) })
	beforeOrigins := make(map[string]model.Origin, len(before.Origins))
	afterOrigins := make(map[string]model.Origin, len(after.Origins))
	for _, origin := range before.Origins {
		beforeOrigins[originKey(origin)] = origin
	}
	for _, origin := range after.Origins {
		afterOrigins[originKey(origin)] = origin
	}
	for key, origin := range beforeOrigins {
		if _, ok := afterOrigins[key]; !ok {
			result.RemovedOrigins = append(result.RemovedOrigins, origin)
		}
	}
	for key, origin := range afterOrigins {
		if _, ok := beforeOrigins[key]; !ok {
			result.AddedOrigins = append(result.AddedOrigins, origin)
		}
	}
	sort.Slice(result.AddedOrigins, func(i, j int) bool { return originKey(result.AddedOrigins[i]) < originKey(result.AddedOrigins[j]) })
	sort.Slice(result.RemovedOrigins, func(i, j int) bool { return originKey(result.RemovedOrigins[i]) < originKey(result.RemovedOrigins[j]) })
	beforeDevelopment := map[string]model.Development{}
	afterDevelopment := map[string]model.Development{}
	for _, source := range before.Development {
		beforeDevelopment[developmentKey(source)] = source
	}
	for _, source := range after.Development {
		afterDevelopment[developmentKey(source)] = source
	}
	for key, source := range beforeDevelopment {
		if _, ok := afterDevelopment[key]; !ok {
			result.RemovedDevelopment = append(result.RemovedDevelopment, source)
		}
	}
	for key, source := range afterDevelopment {
		if _, ok := beforeDevelopment[key]; !ok {
			result.AddedDevelopment = append(result.AddedDevelopment, source)
		}
	}
	sort.Slice(result.AddedDevelopment, func(i, j int) bool {
		return developmentKey(result.AddedDevelopment[i]) < developmentKey(result.AddedDevelopment[j])
	})
	sort.Slice(result.RemovedDevelopment, func(i, j int) bool {
		return developmentKey(result.RemovedDevelopment[i]) < developmentKey(result.RemovedDevelopment[j])
	})
	return result
}

func sameRoot(a, b *model.ProjectIdentity) bool {
	if a == nil || b == nil {
		return a == b
	}
	l, r := *a, *b
	l.Evidence, r.Evidence = model.Evidence{}, model.Evidence{}
	l.Licenses, r.Licenses = licensing.Semantic(l.Licenses), licensing.Semantic(r.Licenses)
	l.Supplier, r.Supplier = semanticEntity(l.Supplier), semanticEntity(r.Supplier)
	l.Manufacturer, r.Manufacturer = semanticEntity(l.Manufacturer), semanticEntity(r.Manufacturer)
	left, _ := json.Marshal(l)
	right, _ := json.Marshal(r)
	return string(left) == string(right)
}

func compareRequirements(before, after []model.VersionRequirement) ([]model.VersionRequirement, []model.VersionRequirement) {
	index := func(items []model.VersionRequirement) map[string]model.VersionRequirement {
		m := make(map[string]model.VersionRequirement, len(items))
		for _, item := range items {
			m[requirementKey(item)] = item
		}
		return m
	}
	only := func(a, b map[string]model.VersionRequirement) []model.VersionRequirement {
		keys := []string{}
		for key := range a {
			if _, found := b[key]; !found {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		out := make([]model.VersionRequirement, 0, len(keys))
		for _, key := range keys {
			out = append(out, a[key])
		}
		return out
	}
	previous, current := index(before), index(after)
	return only(current, previous), only(previous, current)
}

func requirementKey(runtime model.VersionRequirement) string {
	runtime.Evidence = model.Evidence{}
	runtime.Sources = slices.Clone(runtime.Sources)
	for i := range runtime.Sources {
		runtime.Sources[i].Pointer = ""
		runtime.Sources[i].Evidence = nil
	}
	slices.SortFunc(runtime.Sources, func(a, b model.ToolSource) int {
		return strings.Compare(strings.Join([]string{a.Kind, a.Status, a.Platform, a.SafeURL}, "\x00"), strings.Join([]string{b.Kind, b.Status, b.Platform, b.SafeURL}, "\x00"))
	})
	encoded, _ := json.Marshal(runtime)
	return string(encoded)
}

func developmentKey(source model.Development) string {
	return strings.Join([]string{source.Occurrence, source.SafeURL, source.Status, source.Directory}, "\x00")
}

func sameComponent(a, b model.Component) bool {
	a.Evidence, b.Evidence = nil, nil
	a.Licenses, b.Licenses = licensing.Semantic(a.Licenses), licensing.Semantic(b.Licenses)
	a.Supplier, b.Supplier = semanticEntity(a.Supplier), semanticEntity(b.Supplier)
	a.Manufacturer, b.Manufacturer = semanticEntity(a.Manufacturer), semanticEntity(b.Manufacturer)
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return string(left) == string(right)
}

func semanticEntity(entity *model.EntityAssertion) *model.EntityAssertion {
	if entity == nil {
		return nil
	}
	copy := *entity
	copy.Evidence = nil
	return &copy
}

func entityChange(role string, before, after *model.EntityAssertion) []string {
	a, _ := json.Marshal(semanticEntity(before))
	b, _ := json.Marshal(semanticEntity(after))
	if string(a) == string(b) {
		return nil
	}
	label := func(e *model.EntityAssertion) string {
		if e == nil {
			return "unknown"
		}
		value := strconv.Quote(e.Name)
		if e.URL != "" {
			value += " <" + e.URL + ">"
		}
		if e.Basis != "" {
			value += " [" + e.Basis + "]"
		}
		return value
	}
	return []string{"  " + role + ": " + label(before) + " -> " + label(after)}
}

func edgeKey(edge model.Edge) string {
	return strings.Join([]string{edge.From, edge.To, edge.Kind, edge.Condition}, "\x00")
}
func originKey(origin model.Origin) string {
	return strings.Join([]string{origin.Occurrence, origin.Kind, origin.SafeURL, origin.LocalPath, origin.Target, origin.Revision, origin.VCSType, origin.Status}, "\x00")
}

func DiffText(diff Diff) string {
	var lines []string
	scope := func(c model.Component) string { return c.ID }
	if diff.Revisions != nil {
		lines = revisionHeader(diff)
		scope = inputLabel
	}
	edgeKind := func(e model.Edge) string {
		if diff.Revisions != nil && e.Condition != "" {
			return e.Kind + ", " + e.Condition
		}
		return e.Kind
	}
	originLabel := func(o model.Origin) string {
		value := o.SafeURL + o.LocalPath + o.Target
		if diff.Revisions != nil && o.Revision != "" {
			value += "@" + o.Revision
		}
		return value
	}
	label := func(id string) string {
		if name := diff.Endpoints[id]; name != "" {
			return name
		}
		return id
	}
	if change := diff.RootChange; change != nil {
		switch {
		case change.Before == nil:
			lines = append(lines, "+ application "+rootLabel(change.After))
		case change.After == nil:
			lines = append(lines, "- application "+rootLabel(change.Before))
		default:
			lines = append(lines, "~ application "+rootLabel(change.Before)+" -> "+rootLabel(change.After))
			lines = append(lines, entityChange("supplier", change.Before.Supplier, change.After.Supplier)...)
			lines = append(lines, entityChange("manufacturer", change.Before.Manufacturer, change.After.Manufacturer)...)
		}
	}
	for _, runtime := range diff.RemovedRuntimes {
		lines = append(lines, "- runtime "+runtimeLabel(runtime))
	}
	for _, runtime := range diff.AddedRuntimes {
		lines = append(lines, "+ runtime "+runtimeLabel(runtime))
	}
	for _, tool := range diff.RemovedTools {
		lines = append(lines, "- tool "+runtimeLabel(tool))
	}
	for _, tool := range diff.AddedTools {
		lines = append(lines, "+ tool "+runtimeLabel(tool))
	}
	for _, component := range diff.RemovedComponents {
		lines = append(lines, "- package "+component.Name+"@"+component.Version+" ["+scope(component)+"]")
	}
	for _, component := range diff.AddedComponents {
		lines = append(lines, "+ package "+component.Name+"@"+component.Version+" ["+scope(component)+"]")
	}
	for _, change := range diff.ChangedComponents {
		lines = append(lines, "~ package "+change.Before.Name+"@"+change.Before.Version+" -> "+change.After.Name+"@"+change.After.Version+" ["+scope(change.Before)+"]")
		lines = append(lines, entityChange("supplier", change.Before.Supplier, change.After.Supplier)...)
		lines = append(lines, entityChange("manufacturer", change.Before.Manufacturer, change.After.Manufacturer)...)
	}
	for _, edge := range diff.RemovedEdges {
		lines = append(lines, "- edge "+label(edge.From)+" -> "+label(edge.To)+" ("+edgeKind(edge)+")")
	}
	for _, edge := range diff.AddedEdges {
		lines = append(lines, "+ edge "+label(edge.From)+" -> "+label(edge.To)+" ("+edgeKind(edge)+")")
	}
	for _, origin := range diff.RemovedOrigins {
		lines = append(lines, "- origin "+label(origin.Occurrence)+" "+origin.Kind+" "+originLabel(origin))
	}
	for _, origin := range diff.AddedOrigins {
		lines = append(lines, "+ origin "+label(origin.Occurrence)+" "+origin.Kind+" "+originLabel(origin))
	}
	for _, source := range diff.RemovedDevelopment {
		lines = append(lines, "- development "+label(source.Occurrence)+" "+source.SafeURL)
	}
	for _, source := range diff.AddedDevelopment {
		lines = append(lines, "+ development "+label(source.Occurrence)+" "+source.SafeURL)
	}
	lines = append(lines, fmt.Sprintf("coverage: graph %s -> %s; origin %s -> %s", diff.BeforeCoverage.GraphState, diff.AfterCoverage.GraphState, diff.BeforeCoverage.OriginState, diff.AfterCoverage.OriginState))
	return strings.Join(lines, "\n") + "\n"
}

func rootLabel(root *model.ProjectIdentity) string {
	if root.Version == "" {
		return root.Name
	}
	return root.Name + "@" + root.Version
}

func runtimeLabel(runtime model.VersionRequirement) string {
	label := runtime.Name + " " + runtime.Relation + " " + strconv.Quote(runtime.Requirement) + " [" + runtime.Scope + "]"
	if runtime.Policy != "" {
		label += " (policy " + strconv.Quote(runtime.Policy) + ")"
	}
	if runtime.PURL != "" {
		label += " " + runtime.PURL + " (" + runtime.PURLBasis + ")"
	}
	for _, source := range runtime.Sources {
		tag := source.Status
		if source.Platform != "" {
			tag += "," + source.Platform
		}
		label += " " + source.Kind + "[" + tag + "]=" + source.SafeURL
	}
	return label
}
