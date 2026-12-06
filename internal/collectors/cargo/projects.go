package cargo

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

type projectManifest struct {
	conditions conditionIndex
	evidence   model.Evidence
}

type conditionSpec struct{ pin, condition string }
type conditionIndex map[string][]conditionSpec

// Partial comparators such as =1.2 are ranges in Cargo. Build metadata does
// not constrain SemVer precedence, so only a full precision version without
// its build suffix can disambiguate these literal declaration branches.
var literalVersion = regexp.MustCompile(`^=\s*([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?$`)

// Only literal member manifests establish project identity here. Missing,
// inherited or globbed declarations remain explicitly unresolved; no resolver
// is run and an arbitrary source-less lock entry is not assumed to be a member.
func projectManifests(lock string, root *manifest, rootData []byte, doc *model.Document) map[string]*projectManifest {
	result := map[string]*projectManifest{}
	ambiguous := map[string]bool{}
	add := func(m *manifest, path string, data []byte) {
		if m.Package.Name == "" || m.Package.Version == "" {
			return
		}
		key := m.Package.Name + "|" + m.Package.Version
		if result[key] != nil || ambiguous[key] {
			delete(result, key)
			ambiguous[key] = true
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_dependency", Name: "Cargo project " + m.Package.Name})
			return
		}
		evidence := common.Evidence(path, "cargo-manifest", "", data)
		evidence.Method = "manifest-analysis"
		result[key] = &projectManifest{conditions: indexRootConditions(*m), evidence: evidence}
	}
	add(root, filepath.Join(filepath.Dir(lock), "Cargo.toml"), rootData)
	directory, err := filepath.EvalSymlinks(filepath.Dir(lock))
	if err != nil {
		return result
	}
	seen := map[string]bool{}
	for _, member := range root.Workspace.Members {
		unresolved := func() {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_unresolved", Name: member})
		}
		if member == "" || filepath.IsAbs(member) || strings.ContainsAny(member, "*?[") {
			unresolved()
			continue
		}
		excluded := false
		for _, exclusion := range root.Workspace.Exclude {
			if strings.ContainsAny(exclusion, "*?[") {
				unresolved()
				excluded = true
			} else if filepath.Clean(exclusion) == filepath.Clean(member) {
				excluded = true
			}
		}
		if excluded {
			continue
		}
		inputPath := filepath.Join(filepath.Dir(lock), member, "Cargo.toml")
		path, err := filepath.EvalSymlinks(inputPath)
		if err != nil {
			unresolved()
			continue
		}
		relative, err := filepath.Rel(directory, path)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			unresolved()
			continue
		}
		if seen[path] || path == filepath.Join(directory, "Cargo.toml") {
			continue
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		var m manifest
		if err != nil || toml.Unmarshal(data, &m) != nil || m.Package.Name == "" || m.Package.Version == "" {
			unresolved()
			continue
		}
		doc.Sources = append(doc.Sources, inputPath)
		add(&m, inputPath, data)
	}
	return result
}

func indexRootConditions(m manifest) conditionIndex {
	index := conditionIndex{}
	group := func(dependencies map[string]any, scope string) {
		for key, spec := range dependencies {
			name := key
			var version string
			if table, ok := spec.(map[string]any); ok {
				if canonical, ok := table["package"].(string); ok {
					name = canonical
				}
				version, _ = table["version"].(string)
			} else {
				version, _ = spec.(string)
			}
			pin := ""
			if match := literalVersion.FindStringSubmatch(strings.TrimSpace(version)); match != nil {
				pin = match[1]
			}
			condition := scope
			if cargoOptional(spec) {
				if condition != "" {
					condition += " && "
				}
				condition += "optional"
			}
			index[name] = append(index[name], conditionSpec{pin: pin, condition: condition})
		}
	}
	group(m.Dependencies, "")
	group(m.DevDependencies, "group=dev")
	group(m.BuildDependencies, "group=build")
	for target, dependencies := range m.Target {
		group(dependencies.Dependencies, "target="+target)
		group(dependencies.DevDependencies, "target="+target+" && group=dev")
		group(dependencies.BuildDependencies, "target="+target+" && group=build")
	}
	return index
}

func (index conditionIndex) forPackage(pkg lockedPackage) []string {
	conditions := map[string]bool{}
	version, _, _ := strings.Cut(pkg.Version, "+")
	for _, spec := range index[pkg.Name] {
		if spec.pin == "" || spec.pin == version {
			conditions[spec.condition] = true
		}
	}
	var result []string
	for condition := range conditions {
		result = append(result, condition)
	}
	if len(result) == 0 {
		return []string{"manifest_dependency_unmatched"}
	}
	sort.Strings(result)
	return result
}
