package nuget

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// Repository holds scan-local information that is absent from a standalone
// lock scan, including the requirements on outgoing project edges.
type Repository struct {
	restores     map[string]restoredProjects
	declarations map[string]projectIdentity
}

type restoredProjects map[string]restoredProject
type restoredProject struct {
	path         string
	requirements map[string]string
}
type projectIdentity struct {
	name       string
	frameworks []string
}

func identity(file string, props map[string]string) projectIdentity {
	name := props["packageid"]
	if name == "" {
		name = props["assemblyname"]
	}
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	frameworks := props["targetframeworks"]
	if frameworks == "" {
		frameworks = props["targetframework"]
	} else if props["targetframework"] != "" {
		return projectIdentity{}
	}
	id := projectIdentity{name: strings.ToLower(name)}
	if !configID.MatchString(id.name) {
		return projectIdentity{}
	}
	for _, f := range strings.Split(frameworks, ";") {
		f = strings.TrimSpace(f)
		if !configTFM.MatchString(f) {
			return projectIdentity{}
		}
		id.frameworks = append(id.frameworks, strings.ToLower(f))
	}
	return id
}

func (r *Repository) Collect(file, project, root string) (model.Document, error) {
	if IsPackageCache(file) {
		return CollectCache(file, project)
	}
	if IsProject(file) {
		if r.declarations == nil {
			r.declarations = make(map[string]projectIdentity)
		}
		return collectProject(file, project, root, r.declarations)
	}
	if filepath.Base(file) == "packages.config" {
		return CollectPackagesConfig(file, project)
	}
	projects := restoredProjects{}
	read := collectLock
	if filepath.Base(file) == "project.assets.json" {
		read = collectAssets
	}
	doc, err := read(file, project, projects)
	if err == nil && len(projects) > 0 {
		if r.restores == nil {
			r.restores = make(map[string]restoredProjects)
		}
		r.restores[file] = projects
	}
	return doc, err
}

type reference struct {
	path     string
	evidence model.Evidence
}

// Do not follow paths from MSBuild. Only match literal references against
// files the recursive scan already discovered within its own boundary.
func projectReferences(dir string, parent *model.Document) []reference {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var file string
	for _, entry := range entries {
		if !IsProject(entry.Name()) {
			continue
		}
		if file != "" || !entry.Type().IsRegular() {
			return nil
		}
		file = filepath.Join(dir, entry.Name())
	}
	if file == "" {
		return nil
	}
	// Restore discovery skipped this manifest. Protect it as an input
	// even if parsing fails or no child can be reconciled.
	if !slices.Contains(parent.Sources, file) {
		parent.Sources = append(parent.Sources, file)
	}
	project, data, err := readProjectXML(file)
	if err != nil || len(project.Imports)+len(project.Choices) > 0 {
		return nil
	}
	source := common.NewEvidenceSource(file, "nuget-project", data)
	var refs []reference
	for i, group := range project.Groups {
		j := 0
		for _, item := range group.Items {
			if item.XMLName.Local != "ProjectReference" {
				continue
			}
			include := strings.ReplaceAll(item.Include, `\`, "/")
			if group.Condition != "" || item.Condition != "" || item.Exclude != "" || item.Update != "" || item.Remove != "" || len(item.Metadata) > 0 || len(item.OtherAttrs) > 0 || item.Private != "" || item.Version != "" || item.Override != "" ||
				!IsProject(include) || filepath.IsAbs(include) || strings.ContainsAny(include, "$@%*?;") || len(refs) >= maxProjectItems {
				return nil
			}
			ev := source.At(fmt.Sprintf("/Project/ItemGroup/%d/ProjectReference/%d", i, j))
			ev.Method = "manifest-analysis"
			refs = append(refs, reference{filepath.Join(dir, include), ev})
			j++
		}
	}
	return refs
}

type resolution struct {
	project   *model.Component
	record    restoredProject
	packages  map[string]*model.Component
	direct    bool
	condition string
}

func projectTargets(doc *model.Document, restored restoredProjects) map[string][]*resolution {
	targets := map[string][]*resolution{}
	byID := map[string]*resolution{}
	packages := map[string]*model.Component{}
	for i := range doc.Components {
		c := &doc.Components[i]
		if record, ok := restored[c.ID]; ok {
			requirements := map[string]string{}
			for name, value := range record.requirements {
				key := strings.ToLower(name)
				if _, exists := requirements[key]; exists {
					value = ""
				}
				requirements[key] = value
			}
			record.requirements = requirements
			name := strings.ToLower(c.Name)
			target := &resolution{project: c, record: record, packages: map[string]*model.Component{}}
			targets[name] = append(targets[name], target)
			byID[c.ID] = target
		} else if c.Kind == "package" {
			packages[c.ID] = c
		}
	}
	owners := map[string]*resolution{}
	for _, e := range doc.Edges {
		if to := byID[e.To]; to != nil && e.From == "root" && e.Kind == "direct" {
			to.direct = true
		}
		from, to := byID[e.From], packages[e.To]
		if from != nil && to != nil && e.Kind == "depends_on" && from.project.Platform == to.Platform {
			// A project can appear in only one of several restore targets.
			// The restore collector sets the same condition on all its edges.
			from.condition = e.Condition
			name := strings.ToLower(to.Name)
			// A package shared by multiple projects cannot carry a single
			// project-specific constraint without losing its owner.
			if prev := owners[e.To]; prev != nil {
				prev.packages[name] = nil
				to = nil
			} else {
				owners[e.To] = from
			}
			if _, exists := from.packages[name]; exists {
				to = nil
			}
			from.packages[name] = to
		}
	}
	return targets
}

type binding struct {
	parent  *model.Document
	ref     reference
	targets []*resolution
}

// Reconcile only complete, unambiguous project declarations. Keep all
// restored TFM/RID occurrences. An unrelated project or a partial match
// must never remove a standalone inventory or invent a direct package edge.
func (r *Repository) Reconcile(inputs []model.Document) []model.Document {
	if len(r.declarations) == 0 || len(r.restores) == 0 {
		return inputs
	}
	bindings := map[string][]binding{}
	for i := range inputs {
		parent := &inputs[i]
		restored := r.restores[parent.Source]
		if restored == nil {
			continue
		}
		dir := filepath.Dir(parent.Source)
		if filepath.Base(dir) == "obj" && filepath.Base(parent.Source) == "project.assets.json" {
			dir = filepath.Dir(dir)
		}
		targets := projectTargets(parent, restored)
		refs := projectReferences(dir, parent)
		counts := map[string]int{}
		for _, ref := range refs {
			counts[r.declarations[ref.path].name]++
		}
		for _, ref := range refs {
			id, ok := r.declarations[ref.path]
			if !ok {
				continue
			}
			b := binding{parent, ref, targets[id.name]}
			if counts[id.name] != 1 {
				b.targets = nil
			}
			for _, t := range b.targets {
				if path := strings.ReplaceAll(t.record.path, `\`, "/"); path != "" && (filepath.IsAbs(path) || filepath.Join(dir, path) != ref.path) {
					b.targets = nil
					break
				}
			}
			bindings[ref.path] = append(bindings[ref.path], b)
		}
	}
	covered := map[string]bool{}
	touched := map[*model.Document]bool{}
	for i := range inputs {
		child := &inputs[i]
		links := bindings[child.Source]
		if len(links) == 1 && links[0].matches(child, r.declarations[child.Source]) {
			links[0].attach(child)
			touched[links[0].parent] = true
			covered[child.Source] = true
		}
	}
	for parent := range touched {
		finalizeRestore(parent)
	}
	out := inputs[:0]
	for _, doc := range inputs {
		if !covered[doc.Source] {
			out = append(out, doc)
		}
	}
	return out
}

func (b binding) matches(child *model.Document, id projectIdentity) bool {
	if len(b.targets) == 0 || len(child.Components) == 0 || len(child.Edges) != len(child.Components) {
		return false
	}
	for _, issue := range child.Coverage.Issues {
		switch issue.Code {
		case "missing_source", "version_unresolved", "transitive_graph_unavailable", "nuget_restore_unverified":
		default:
			return false
		}
	}
	seen := map[string]bool{}
	for _, c := range child.Components {
		key := strings.ToLower(c.Name)
		if seen[key] || c.Kind != "package" || !strings.HasPrefix(c.Context, "nuget=declared;requirement=") {
			return false
		}
		seen[key] = true
	}
	frameworks := map[string]bool{}
	for _, target := range b.targets {
		tfm, _, _ := strings.Cut(target.project.Platform, "/")
		frameworks[strings.ToLower(tfm)] = true
		for _, c := range child.Components {
			resolved := target.packages[strings.ToLower(c.Name)]
			if resolved == nil || resolved.Context != "" {
				return false
			}
			spec, _, _ := strings.Cut(strings.TrimPrefix(c.Context, "nuget=declared;requirement="), ";")
			if !restoreSatisfies(spec, target.record.requirements[strings.ToLower(resolved.Name)], resolved.Version) {
				return false
			}
		}
	}
	for _, f := range id.frameworks {
		if !frameworks[f] {
			return false
		}
		delete(frameworks, f)
	}
	return len(frameworks) == 0
}

func (b binding) attach(child *model.Document) {
	for _, t := range b.targets {
		t.project.Evidence = append(t.project.Evidence, b.ref.evidence)
		if !t.direct {
			edge := model.Edge{From: "root", To: t.project.ID, Kind: "direct", Condition: t.condition, Evidence: b.ref.evidence}
			b.parent.Edges = append(b.parent.Edges, edge)
		}
		for _, declaration := range child.Components {
			c := t.packages[strings.ToLower(declaration.Name)]
			c.Context = "nuget=resolved" + strings.TrimPrefix(declaration.Context, "nuget=declared")
			c.Evidence = append(c.Evidence, declaration.Evidence...)
		}
	}
	b.parent.Sources = append(b.parent.Sources, child.Source)
	b.parent.Sources = append(b.parent.Sources, child.Sources...)
}

func finalizeRestore(parent *model.Document) {
	// Keep the diagnostic unless every restored project in the target
	// now has explicit direct-reference evidence.
	missing := map[string]bool{}
	direct := map[string]bool{}
	for _, e := range parent.Edges {
		if e.From == "root" && e.Kind == "direct" {
			direct[e.To] = true
		}
	}
	for _, c := range parent.Components {
		if c.Kind == "application" && !direct[c.ID] {
			missing[c.Platform] = true
		}
	}
	parent.Coverage.Issues = slices.DeleteFunc(parent.Coverage.Issues, func(issue model.Issue) bool {
		return issue.Code == "missing_direct_dependencies" && issue.Scope == "project references" && !missing[issue.Name]
	})
	parent.Coverage.Issues = append(parent.Coverage.Issues, model.Issue{Code: "manifest_freshness_unverified", Name: filepath.Base(parent.Source)})
	common.Finalize(parent)
}
