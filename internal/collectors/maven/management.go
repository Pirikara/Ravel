package maven

import (
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

// Local management supplies version/scope defaults, not additional inventory. Imported BOMs
// and parent models require other POM content and are deliberately not guessed.
type pomManagedEntry struct {
	dependency pomDependency
	index      int
}

func localPOMManagement(entries []pomDependency, properties pomProperties) (map[string]pomManagedEntry, []model.Issue) {
	managed := map[string]pomManagedEntry{}
	ambiguous := map[string]bool{}
	var issues []model.Issue
	for index, entry := range entries {
		if strings.TrimSpace(entry.Scope) == "import" {
			issues = append(issues, model.Issue{Code: "unresolved_dependency", Name: entry.GroupID + ":" + entry.ArtifactID, Scope: "imported_bom"})
			continue
		}
		key, ok := pomManagementKey(entry, properties)
		if !ok {
			issues = append(issues, model.Issue{Code: "unresolved_dependency", Name: entry.GroupID + ":" + entry.ArtifactID, Scope: "dependencyManagement"})
			continue
		}
		if _, exists := managed[key]; exists || ambiguous[key] {
			delete(managed, key)
			ambiguous[key] = true
			issues = append(issues, model.Issue{Code: "duplicate_spec", Name: entry.GroupID + ":" + entry.ArtifactID, Scope: "dependencyManagement"})
			continue
		}
		managed[key] = pomManagedEntry{dependency: entry, index: index}
	}
	return managed, issues
}

func pomManagementKey(dep pomDependency, properties pomProperties) (string, bool) {
	values := []string{dep.GroupID, dep.ArtifactID, dep.Type, dep.Classifier}
	for i, value := range values {
		expanded, ok := expandPOMValue(strings.TrimSpace(value), properties)
		if !ok || strings.ContainsAny(expanded, "$<> \t\r\n") {
			return "", false
		}
		values[i] = expanded
	}
	if values[0] == "" || values[1] == "" {
		return "", false
	}
	if values[2] == "" {
		values[2] = "jar"
	}
	return strings.Join(values, "\x00"), true
}

func applyPOMManagement(dep pomDependency, managed map[string]pomManagedEntry, properties pomProperties) (pomDependency, int) {
	key, ok := pomManagementKey(dep, properties)
	if !ok {
		return dep, -1
	}
	entry, found := managed[key]
	if !found {
		return dep, -1
	}
	used := false
	if strings.TrimSpace(dep.Version) == "" && strings.TrimSpace(entry.dependency.Version) != "" {
		dep.Version = entry.dependency.Version
		used = true
	}
	if strings.TrimSpace(dep.Scope) == "" && strings.TrimSpace(entry.dependency.Scope) != "" {
		dep.Scope = entry.dependency.Scope
		used = true
	}
	if used {
		return dep, entry.index
	}
	return dep, -1
}
