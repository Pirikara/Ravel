package python

import (
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/pelletier/go-toml/v2"
)

const maxProjectManifestBytes = 2 << 20
const maxProjectRequirements = 4096

type projectManifest struct {
	Project *struct {
		Dependencies []string            `toml:"dependencies"`
		Optional     map[string][]string `toml:"optional-dependencies"`
		Dynamic      []string            `toml:"dynamic"`
	} `toml:"project"`
	Groups map[string][]any `toml:"dependency-groups"`
}

// HasProjectDeclarations avoids treating a tool-only pyproject as a package
// inventory. Explicit file scans still report malformed input through CollectProject.
func HasProjectDeclarations(file string) bool {
	data, err := readProjectManifest(file)
	var manifest projectManifest
	return err == nil && toml.Unmarshal(data, &manifest) == nil && (manifest.Project != nil || manifest.Groups != nil)
}

// CollectProject inventories static PEP 621 and PEP 735 declarations. It never
// resolves a version range, evaluates a marker, or executes a build backend.
func CollectProject(file, project string) (model.Document, error) {
	data, err := readProjectManifest(file)
	if err != nil {
		return model.Document{}, err
	}
	var manifest projectManifest
	if err := toml.Unmarshal(data, &manifest); err != nil {
		return model.Document{}, fmt.Errorf("invalid pyproject.toml: %w", err)
	}
	doc := common.NewDocument(file, project, "pyproject", data)
	manifestEvidence := common.NewEvidenceSource(file, "python-pyproject", data)
	doc.Coverage.GraphState = "partial"
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "transitive_graph_unavailable"})
	issue := func(code, name string) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: name, Scope: file})
	}
	count := 0
	seen := map[string]bool{}
	add := func(text, pointer, condition string) {
		count++
		if count > maxProjectRequirements {
			if count == maxProjectRequirements+1 {
				issue("python_manifest_requirements_limited", "")
			}
			return
		}
		requirement, source, ok := parseProjectRequirement(text)
		if !ok {
			issue("unsupported_requirement", pointer)
			return
		}
		ev := manifestEvidence.At(pointer)
		ev.Method = "source-analysis"
		ref := "pyproject:" + common.ID(pointer+"|"+condition)
		if seen[ref] {
			return
		}
		seen[ref] = true
		component := model.Component{ID: ref, Kind: "package", Name: requirement.name, Version: requirement.exactVersion, Context: "status=declared", Evidence: []model.Evidence{ev}}
		if component.Version != "" {
			component.PURL = DistributionPURL(component.Name, component.Version)
			component.PURLBasis = "ecosystem_inferred"
		}
		if requirement.extras != "" {
			component.Context += ";requestedExtras=" + requirement.extras
			issue("requested_extra_graph_unavailable", requirement.name)
		}
		conditions := nonempty(condition, requirement.marker)
		if requirement.constraint != "" {
			conditions = append(conditions, "constraint=("+requirement.constraint+")")
		}
		if requirement.exactVersion == "" {
			issue("unresolved_version", requirement.name)
		}
		if condition != "" || requirement.marker != "" {
			issue("conditional_graph", requirement.name)
		}
		doc.Components = append(doc.Components, component)
		doc.Edges = append(doc.Edges, model.Edge{From: "root", To: ref, Kind: "direct", Condition: strings.Join(conditions, " && "), Evidence: ev})
		if source == "" {
			issue("missing_source", requirement.name)
			return
		}
		if origin, ok := directRequirementOrigin(source); ok {
			origin.Occurrence, origin.Evidence = ref, ev
			doc.Origins = append(doc.Origins, origin)
		} else {
			issue("unsafe_or_invalid_source", requirement.name)
		}
	}
	pointerKey := func(value string) string {
		return strings.NewReplacer("~", "~0", "/", "~1").Replace(value)
	}
	if manifest.Project != nil {
		p := manifest.Project
		if slices.Contains(p.Dynamic, "dependencies") {
			issue("python_manifest_dynamic_dependencies", "dependencies")
		} else {
			for i, text := range p.Dependencies {
				add(text, fmt.Sprintf("/project/dependencies/%d", i), "")
			}
		}
		if slices.Contains(p.Dynamic, "optional-dependencies") {
			issue("python_manifest_dynamic_dependencies", "optional-dependencies")
		} else {
			for _, extra := range sortedProjectKeys(p.Optional) {
				for i, text := range p.Optional[extra] {
					add(text, fmt.Sprintf("/project/optional-dependencies/%s/%d", pointerKey(extra), i), "extra="+normalized(extra))
				}
			}
		}
	} else if manifest.Groups == nil {
		issue("python_manifest_metadata_unavailable", "project")
	}
	visitProjectGroups(manifest.Groups, add, issue)
	collectProjectDevelopment(&doc, file)
	common.Finalize(&doc)
	return doc, nil
}

// visitProjectGroups expands PEP 735 includes without evaluating environments.
// Reuse the same bounded traversal for standalone and lock-backed manifests.
func visitProjectGroups(declarations map[string][]any, add func(string, string, string), issue func(string, string)) {
	pointerKey := func(value string) string {
		return strings.NewReplacer("~", "~0", "/", "~1").Replace(value)
	}
	groups := map[string]string{}
	for _, group := range sortedProjectKeys(declarations) {
		key := normalized(group)
		if _, exists := groups[key]; exists {
			groups[key] = ""
			issue("python_manifest_group_ambiguous", key)
		} else {
			groups[key] = group
		}
	}
	visits := 0
	requirements := 0
	var visit func(string, string, map[string]bool)
	visit = func(group, selected string, active map[string]bool) {
		visits++
		if active[group] || len(active) >= 64 || requirements >= maxProjectRequirements || visits > maxProjectRequirements {
			issue("python_manifest_group_unresolved", group)
			return
		}
		active[group] = true
		defer delete(active, group)
		for i, entry := range declarations[group] {
			if requirements >= maxProjectRequirements || visits > maxProjectRequirements {
				issue("python_manifest_requirements_limited", group)
				return
			}
			pointer := fmt.Sprintf("/dependency-groups/%s/%d", pointerKey(group), i)
			if text, ok := entry.(string); ok {
				requirements++
				add(text, pointer, "group="+normalized(selected))
				continue
			}
			include, ok := entry.(map[string]any)
			name, valid := include["include-group"].(string)
			if !ok || !valid || len(include) != 1 || groups[normalized(name)] == "" {
				issue("python_manifest_group_unresolved", pointer)
				continue
			}
			visit(groups[normalized(name)], selected, active)
		}
	}
	for _, group := range sortedProjectKeys(declarations) {
		if groups[normalized(group)] != "" {
			visit(group, group, map[string]bool{})
		}
	}
}

func readProjectManifest(file string) ([]byte, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxProjectManifestBytes {
		return nil, fmt.Errorf("pyproject.toml is not a regular file or exceeds %d bytes", maxProjectManifestBytes)
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxProjectManifestBytes {
		return nil, fmt.Errorf("pyproject.toml is not a regular file or exceeds %d bytes", maxProjectManifestBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProjectManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProjectManifestBytes {
		return nil, fmt.Errorf("pyproject.toml exceeds %d bytes", maxProjectManifestBytes)
	}
	return data, nil
}

func sortedProjectKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func parseProjectRequirement(text string) (installedRequirement, string, bool) {
	if len(text) > 4096 || strings.ContainsAny(text, "\x00\r\n") {
		return installedRequirement{}, "", false
	}
	before, after, direct := strings.Cut(strings.TrimSpace(text), "@")
	if !direct {
		requirement, ok := parseInstalledRequirement(text)
		return requirement, "", ok
	}
	requirement, ok := parseInstalledRequirement(before)
	if !ok || requirement.exactVersion != "" || requirement.constraint != "" || requirement.marker != "" {
		return installedRequirement{}, "", false
	}
	source := strings.TrimSpace(after)
	// URL requirements delimit a marker with whitespace followed by ';'. A
	// semicolon inside a URL path is part of the locator, not a marker.
	if body, marker := requirementMarker(source, true); body != source {
		parsed, valid := parseInstalledRequirement(requirement.name + ";" + marker)
		if !valid {
			return installedRequirement{}, "", false
		}
		requirement.marker, source = parsed.marker, body
	}
	if source == "" || strings.ContainsAny(source, " \t\r\n") {
		return installedRequirement{}, "", false
	}
	return requirement, source, true
}
