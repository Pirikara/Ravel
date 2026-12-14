package common

import (
	"path/filepath"
	"strings"
	"unicode"

	"github.com/Pirikara/Ravel/internal/model"
)

// RecordRuntime preserves the scope and evidence of a static runtime declaration.
func RecordRuntime(doc *model.Document, name, value, relation, policy string, ev model.Evidence) {
	RecordScopedRuntime(doc, name, value, relation, policy, filepath.Dir(ev.InputPath), ev)
}

// RecordScopedRuntime binds the declaration to its project, script, or workflow.
func RecordScopedRuntime(doc *model.Document, name, value, relation, policy, scope string, ev model.Evidence) {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" || value == "system" || strings.ContainsAny(value, "${}\x00") {
		return
	}
	if len(value) > 128 || strings.IndexFunc(value, unicode.IsControl) >= 0 || strings.IndexFunc(policy, unicode.IsControl) >= 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "runtime_declaration_invalid", Name: name, Scope: ev.InputPath})
		return
	}
	doc.Runtimes = append(doc.Runtimes, model.RuntimeRequirement{
		Name: name, Requirement: value, Relation: relation, Scope: scope, Policy: policy, Evidence: ev,
	})
}
