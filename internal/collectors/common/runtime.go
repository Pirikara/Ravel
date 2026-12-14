package common

import (
	"path/filepath"
	"strings"
	"unicode"

	"github.com/Pirikara/Ravel/internal/model"
)

// RecordRuntime preserves the scope and evidence of a static runtime declaration.
func RecordRuntime(doc *model.Document, name, value, relation, policy string, ev model.Evidence) {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" || value == "system" || strings.ContainsAny(value, "${}\x00") {
		return
	}
	if len(value) > 128 || strings.IndexFunc(value, unicode.IsControl) >= 0 || strings.IndexFunc(policy, unicode.IsControl) >= 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "runtime_declaration_invalid", Name: name, Scope: ev.InputPath})
		return
	}
	doc.Runtimes = append(doc.Runtimes, model.RuntimeRequirement{
		Name: name, Requirement: value, Relation: relation, Scope: filepath.Dir(ev.InputPath), Policy: policy, Evidence: ev,
	})
}
