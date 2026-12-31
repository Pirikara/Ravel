package maven

import (
	"fmt"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// Management supplies version and scope defaults to direct declarations.
type pomManagedEntry struct {
	dependency pomDependency
	evidence   model.Evidence
}

func localPOMManagement(entries []pomDependency, properties pomProperties, source common.EvidenceSource) (map[string]pomManagedEntry, []model.Issue) {
	managed := map[string]pomManagedEntry{}
	ambiguous := map[string]bool{}
	var issues []model.Issue
	for index, entry := range entries {
		if strings.TrimSpace(entry.Scope) == "import" {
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
		evidence := source.At(fmt.Sprintf("/dependencyManagement/dependencies/%d", index))
		evidence.Method = "manifest-declaration"
		managed[key] = pomManagedEntry{dependency: entry, evidence: evidence}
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

func applyPOMManagement(dep pomDependency, managed map[string]pomManagedEntry, properties pomProperties) (pomDependency, model.Evidence) {
	key, ok := pomManagementKey(dep, properties)
	if !ok {
		return dep, model.Evidence{}
	}
	entry, found := managed[key]
	if !found {
		return dep, model.Evidence{}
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
		return dep, entry.evidence
	}
	return dep, model.Evidence{}
}
