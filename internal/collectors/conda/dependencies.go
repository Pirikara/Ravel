package conda

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

const maxInstalledDependencyDeclarations = 200000

var dependencyVersion = regexp.MustCompile(`^[A-Za-z0-9._*+!~<>=,|^-]+$`)
var dependencyBuild = regexp.MustCompile(`^[A-Za-z0-9_.*-]+$`)

// LinkInstalledDependencies preserves declaration links to a unique installed
// candidate in the same environment. Constraints remain conditional: this does
// not run Conda's solver or establish build/virtual-package activation.
func LinkInstalledDependencies(doc *model.Document, records []InstalledRecord) {
	type key struct{ environment, name string }
	index := make(map[key][]string, len(records))
	for _, record := range records {
		k := key{record.environment, record.name}
		index[k] = append(index[k], record.id)
	}
	declarations := 0
	for _, record := range records {
		for i, spec := range record.depends {
			declarations++
			if declarations > maxInstalledDependencyDeclarations {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conda_installed_dependency_limit"})
				return
			}
			fields := strings.Fields(spec)
			if len(fields) == 0 || len(fields) > 3 || !packageName.MatchString(fields[0]) ||
				len(fields) > 1 && !dependencyVersion.MatchString(fields[1]) ||
				len(fields) > 2 && !dependencyBuild.MatchString(fields[2]) {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conda_installed_dependency_invalid", Name: record.name})
				continue
			}
			name := fields[0]
			if strings.HasPrefix(name, "__") {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conda_virtual_requirement_unresolved", Name: name, Scope: record.environment})
				continue
			}
			matches := index[key{record.environment, name}]
			if len(matches) != 1 || matches[0] == record.id {
				code := "unresolved_dependency"
				if len(matches) > 1 {
					code = "ambiguous_dependency"
				}
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: name, Scope: record.environment})
				continue
			}
			evidence := record.evidence
			evidence.Pointer = fmt.Sprintf("/depends/%d", i)
			doc.Edges = append(doc.Edges, model.Edge{From: record.id, To: matches[0], Kind: "depends_on",
				Condition: "conda_constraint=unverified;requirement=" + strings.Join(fields, " "), Evidence: evidence})
		}
	}
}
