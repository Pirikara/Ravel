package python

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

type poetryFile struct {
	Hash string `toml:"hash"`
}

type poetryLock struct {
	Package  []poetryPackage `toml:"package"`
	Metadata struct {
		LockVersion    string                  `toml:"lock-version"`
		Files          map[string][]poetryFile `toml:"files"`
		PythonVersions string                  `toml:"python-versions"`
	} `toml:"metadata"`
}

type poetryPackage struct {
	Category     string         `toml:"category"`
	Marker       string         `toml:"marker"`
	Name         string         `toml:"name"`
	Version      string         `toml:"version"`
	Optional     bool           `toml:"optional"`
	Groups       []string       `toml:"groups"`
	Markers      any            `toml:"markers"`
	Dependencies map[string]any `toml:"dependencies"`
	Files        []poetryFile   `toml:"files"`
	Source       struct {
		Type              string `toml:"type"`
		URL               string `toml:"url"`
		Reference         string `toml:"reference"`
		ResolvedReference string `toml:"resolved_reference"`
		Subdirectory      string `toml:"subdirectory"`
	} `toml:"source"`
}

type poetryGroup struct {
	Dependencies  map[string]any `toml:"dependencies"`
	IncludeGroups []string       `toml:"include-groups"`
}

type poetryManifest struct {
	Groups  map[string][]any `toml:"dependency-groups"`
	Project struct {
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
	Tool struct {
		Poetry struct {
			DevDependencies map[string]any         `toml:"dev-dependencies"`
			Dependencies    map[string]any         `toml:"dependencies"`
			Extras          map[string][]string    `toml:"extras"`
			Group           map[string]poetryGroup `toml:"group"`
		} `toml:"poetry"`
	} `toml:"tool"`
}

type poetryNode struct {
	ref       string
	pkg       poetryPackage
	condition string
}

var requirementName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

func CollectPoetry(file, project string) (model.Document, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return model.Document{}, err
	}
	var lock poetryLock
	if err := toml.Unmarshal(data, &lock); err != nil {
		return model.Document{}, fmt.Errorf("invalid poetry.lock: %w", err)
	}
	if lock.Metadata.LockVersion != "1.0" && lock.Metadata.LockVersion != "1.1" && lock.Metadata.LockVersion != "2.0" && lock.Metadata.LockVersion != "2.1" {
		return model.Document{}, fmt.Errorf("unsupported poetry.lock version %q", lock.Metadata.LockVersion)
	}
	doc := common.NewDocument(file, project, "poetry", data)
	lockEvidence := common.NewEvidenceSource(file, "poetry-lock", data)
	doc.InputSnapshots = []model.InputSnapshot{lockEvidence.Snapshot("poetry-lock-file")}
	if value := lock.Metadata.PythonVersions; value != "" {
		common.RecordRuntime(&doc, "python", value, "compatibility", "", lockEvidence.At("/metadata/python-versions"))
	}
	// V1 stores files by distribution name, across all versions.
	counts := make(map[string]int)
	for _, pkg := range lock.Package {
		counts[normalized(pkg.Name)]++
	}
	byName := map[string][]poetryNode{}
	for i, pkg := range lock.Package {
		if pkg.Name == "" || pkg.Version == "" {
			return model.Document{}, fmt.Errorf("poetry package %d missing name or version", i)
		}
		ref := "poetry:" + common.ID(fmt.Sprintf("%d|%s|%s", i, pkg.Name, pkg.Version))
		ev := lockEvidence.At(fmt.Sprintf("/package/%d", i))
		component := model.Component{ID: ref, Kind: "package", Name: pkg.Name, Version: pkg.Version, Evidence: []model.Evidence{ev}}
		if (pkg.Source.Type == "legacy" || pkg.Source.Type == "index") && defaultPyPIIndex(pkg.Source.URL) {
			component.PURL = purl(pkg.Name, pkg.Version)
		} else if pkg.Source.Type == "" && pkg.Source.URL == "" && pkg.Source.Reference == "" && pkg.Source.ResolvedReference == "" {
			// A source-silent lock entry still has a Python package coordinate.
			// This is not evidence that the artifact came from public PyPI.
			component.PURL = purl(pkg.Name, pkg.Version)
			component.PURLBasis = "ecosystem_inferred"
		}
		if pkg.Files == nil && strings.HasPrefix(lock.Metadata.LockVersion, "1.") && pkg.Source.Type == "" && counts[normalized(pkg.Name)] == 1 {
			pkg.Files = lock.Metadata.Files[pkg.Name]
		}
		if len(pkg.Files) == 1 {
			component.Hashes = common.HexSHA256(strings.TrimPrefix(pkg.Files[0].Hash, "sha256:"))
		}
		doc.Components = append(doc.Components, component)
		if strings.HasPrefix(lock.Metadata.LockVersion, "1.") {
			if len(pkg.Groups) == 0 && pkg.Category != "" {
				pkg.Groups = []string{pkg.Category}
			}
			if pkg.Markers == nil && pkg.Marker != "" {
				pkg.Markers = pkg.Marker
			}
		}
		condition := poetryPackageCondition(pkg)
		if condition != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: pkg.Name})
		}
		byName[normalized(pkg.Name)] = append(byName[normalized(pkg.Name)], poetryNode{ref: ref, pkg: pkg, condition: condition})
		switch pkg.Source.Type {
		case "legacy", "index":
			addURLOrigin(&doc, ref, "declared_registry", pkg.Source.URL, "", ev, pkg.Name)
		case "git":
			revision := pkg.Source.ResolvedReference
			if !commitID.MatchString(revision) {
				revision = ""
			}
			addURLOrigin(&doc, ref, "vcs", pkg.Source.URL, revision, ev, pkg.Name)
		case "url":
			addURLOrigin(&doc, ref, "download_url", pkg.Source.URL, "", ev, pkg.Name)
		case "directory", "file":
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", Status: "declared", Evidence: ev})
		default:
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: pkg.Name})
		}
	}
	resolve := func(name string, spec any) poetryNode {
		matches := byName[normalized(name)]
		if git := poetryGitSpec(spec); git.declared {
			matches = slices.DeleteFunc(slices.Clone(matches), func(candidate poetryNode) bool {
				return !git.matches(candidate.pkg)
			})
		}
		constraint := poetryVersionText(spec)
		if constraint != "" && constraint != "*" {
			var filtered []poetryNode
			unverified := false
			for _, candidate := range matches {
				matched, verified := poetryConstraintMatch(constraint, candidate.pkg.Version)
				if matched || !verified {
					filtered = append(filtered, candidate)
					unverified = unverified || !verified
				}
			}
			matches = filtered
			if len(matches) == 1 && unverified {
				issue := model.Issue{Code: "dependency_constraint_unverified", Name: name}
				if poetryLiteralPin.MatchString(constraint) {
					issue.Scope = constraint
				}
				doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
			}
		}
		if len(matches) == 1 {
			return matches[0]
		}
		code := "unresolved_dependency"
		if len(matches) > 1 {
			code = "ambiguous_dependency"
		}
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: name})
		return poetryNode{}
	}
	for _, nodes := range byName {
		for _, n := range nodes {
			for name, spec := range n.pkg.Dependencies {
				for _, variant := range poetryVariants(spec) {
					to := resolve(name, variant)
					if to.ref == "" {
						continue
					}
					condition := poetryEdgeCondition(n.condition, poetryDependencyCondition(variant), to.condition)
					if condition != "" {
						doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: name})
					}
					doc.Edges = append(doc.Edges, model.Edge{From: n.ref, To: to.ref, Kind: "depends_on", Condition: condition, Evidence: lockEvidence.At("/package/dependencies/" + name)})
				}
			}
		}
	}
	manifestData, err := os.ReadFile(filepath.Join(filepath.Dir(file), "pyproject.toml"))
	if err != nil {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_direct_dependencies"})
	} else {
		doc.Sources = append(doc.Sources, filepath.Join(filepath.Dir(file), "pyproject.toml"))
		var manifest poetryManifest
		if err := toml.Unmarshal(manifestData, &manifest); err != nil {
			return model.Document{}, fmt.Errorf("invalid pyproject.toml: %w", err)
		}
		type rootDependency struct {
			name, condition, pointer string
			spec                     any
		}
		roots := []rootDependency{}
		type rootKey struct {
			name, condition, version string
			git                      poetryGitSelector
		}
		seenRoots := map[rootKey]int{}
		addRoot := func(name, condition string, spec any, pointer string) {
			key := rootKey{normalized(name), condition, poetryVersionText(spec), poetryGitSpec(spec)}
			if pointer == "" {
				pointer = "/dependencies/" + name
			}
			candidate := rootDependency{name: name, condition: condition, pointer: pointer, spec: spec}
			if index, exists := seenRoots[key]; exists {
				// Keep the spelling, specifier and evidence from one declaration.
				prev := roots[index]
				if name < prev.name || name == prev.name && pointer < prev.pointer {
					roots[index] = candidate
				}
				return
			}
			seenRoots[key] = len(roots)
			roots = append(roots, candidate)
		}
		addRequirement := func(req, scope, pointer string) {
			match := requirementName.FindStringSubmatch(req)
			if len(match) != 2 {
				return
			}
			var spec any
			_, marker := requirementMarker(req, strings.Contains(req, "@"))
			if parsed, ok := parseInstalledRequirement(req); ok {
				spec = parsed.constraint
				if parsed.exactVersion != "" {
					spec = "==" + parsed.exactVersion
				}
			}
			addRoot(match[1], strings.Join(nonempty(scope, marker), " && "), spec, pointer)
		}
		for _, req := range manifest.Project.Dependencies {
			addRequirement(req, "", "")
		}
		for extra, requirements := range manifest.Project.OptionalDependencies {
			for _, req := range requirements {
				addRequirement(req, "extra="+extra, "")
			}
		}
		groupIssue := func(code, name string) {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{
				Code: code, Name: name, Scope: filepath.Join(filepath.Dir(file), "pyproject.toml"),
			})
		}
		visitProjectGroups(manifest.Groups, func(requirement, pointer, condition string) {
			addRequirement(requirement, condition, pointer)
		}, groupIssue)
		extrasByDependency := map[string][]string{}
		for _, extra := range sortedProjectKeys(manifest.Tool.Poetry.Extras) {
			for _, name := range manifest.Tool.Poetry.Extras[extra] {
				key := normalized(name)
				extrasByDependency[key] = append(extrasByDependency[key], normalized(extra))
			}
		}
		for name, spec := range manifest.Tool.Poetry.Dependencies {
			if strings.EqualFold(name, "python") {
				continue
			}
			for _, variant := range poetryVariants(spec) {
				fields, _ := variant.(map[string]any)
				optional, _ := fields["optional"].(bool)
				if extras := extrasByDependency[normalized(name)]; optional && len(extras) > 0 {
					for _, extra := range extras {
						addRoot(name, strings.Join(nonempty("extra="+extra, poetryDependencyCondition(variant)), " && "), variant, "")
					}
					continue
				}
				addRoot(name, poetryDependencyCondition(variant), variant, "")
			}
		}
		for name, spec := range manifest.Tool.Poetry.DevDependencies {
			for _, variant := range poetryVariants(spec) {
				addRoot(name, strings.Join(nonempty("group=dev", poetryDependencyCondition(variant)), " && "), variant, "/tool/poetry/dev-dependencies/"+name)
			}
		}
		visitPoetryGroups(manifest.Tool.Poetry.Group, addRoot, groupIssue)
		if len(roots) == 0 {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_direct_dependencies"})
		}
		sort.Slice(roots, func(i, j int) bool {
			if roots[i].name != roots[j].name {
				return roots[i].name < roots[j].name
			}
			if roots[i].condition != roots[j].condition {
				return roots[i].condition < roots[j].condition
			}
			return poetryVersionText(roots[i].spec) < poetryVersionText(roots[j].spec)
		})
		seenEdges := map[string]bool{}
		for _, root := range roots {
			to := resolve(root.name, root.spec)
			if to.ref == "" {
				continue
			}
			condition := to.condition
			if root.condition != to.condition && !strings.HasPrefix(to.condition, root.condition+" && ") {
				condition = strings.Join(nonempty(root.condition, to.condition), " && ")
			}
			key := to.ref + "\x00" + condition
			if seenEdges[key] {
				continue
			}
			seenEdges[key] = true
			if condition != "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: root.name})
			}
			doc.Edges = append(doc.Edges, model.Edge{From: "root", To: to.ref, Kind: "direct", Condition: condition, Evidence: common.Evidence(filepath.Join(filepath.Dir(file), "pyproject.toml"), "poetry-manifest", root.pointer, manifestData)})
		}
		// Poetry's content-hash is not checked here; a changed manifest can give
		// incorrect root edges even when package-to-package edges are intact.
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "manifest_freshness_unverified"})
	}
	collectProjectDevelopment(&doc, file)
	finalizeLock(&doc)
	return doc, nil
}

func poetryVariants(spec any) []any {
	if variants, ok := spec.([]any); ok {
		return variants
	}
	return []any{spec}
}

func poetryVersionText(spec any) string {
	switch value := spec.(type) {
	case string:
		return strings.TrimSpace(value)
	case map[string]any:
		if version, ok := value["version"].(string); ok {
			return strings.TrimSpace(version)
		}
	}
	return ""
}

func poetryEdgeCondition(parts ...string) string {
	var conditions []string
	for _, part := range parts {
		if part != "" && !slices.Contains(conditions, part) {
			conditions = append(conditions, part)
		}
	}
	return strings.Join(conditions, " && ")
}

func poetryPackageCondition(pkg poetryPackage) string {
	conditions := []string{}
	if pkg.Optional {
		conditions = append(conditions, "optional")
	}
	if len(pkg.Groups) > 0 {
		main := false
		for _, group := range pkg.Groups {
			if group == "main" {
				main = true
			}
		}
		if !main {
			conditions = append(conditions, "group="+strings.Join(pkg.Groups, "|"))
		}
	}
	switch marker := pkg.Markers.(type) {
	case string:
		if marker != "" {
			conditions = append(conditions, marker)
		}
	case map[string]any:
		keys := make([]string, 0, len(marker))
		for key := range marker {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		clauses := []string{}
		for _, key := range keys {
			if text, ok := marker[key].(string); ok && text != "" {
				clauses = append(clauses, "(group="+key+" && ("+text+"))")
			}
		}
		if len(clauses) > 0 {
			conditions = append(conditions, "("+strings.Join(clauses, " || ")+")")
		}
	}
	return strings.Join(conditions, " && ")
}

func poetryDependencyCondition(spec any) string {
	switch value := spec.(type) {
	case map[string]any:
		conditions := []string{}
		if optional, ok := value["optional"].(bool); ok && optional {
			conditions = append(conditions, "optional")
		}
		if marker, ok := value["markers"].(string); ok && marker != "" {
			conditions = append(conditions, marker)
		}
		return strings.Join(conditions, " && ")
	case []any:
		return "variant"
	}
	return ""
}
