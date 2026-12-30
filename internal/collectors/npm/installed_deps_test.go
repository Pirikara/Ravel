package npm

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestInstalledRangeConditions(t *testing.T) {
	const base = "app/node_modules/"
	const nested = base + "parent/node_modules/leaf/package.json"
	for _, tc := range []struct {
		label, field, spec, version, want string
	}{
		{"higher minor", "dependencies", "^1.2.0", "1.3.1", ""},
		{"zero major", "dependencies", "^0.2.0", "0.2.9", ""},
		{"zero minor", "dependencies", "^0.0.1", "0.0.1", ""},
		{"optional", "optionalDependencies", "^1.2.0", "1.2.0", "optional && constraint=(^1.2.0)"},
		{"peer", "peerDependencies", "^1.2.0", "1.2.0", "peer && constraint=(^1.2.0)"},
		{"hoisted", "dependencies", "^1.2.0", "1.3.0", ""},
		{"hoisted tilde", "dependencies", "~1.2.0", "1.2.9", ""},
		{"hoisted major", "dependencies", "1", "1.4.0", ""},
		{"hoisted wildcard", "dependencies", "*", "1.4.0", ""},
		{"hoisted wildcard version not verified", "dependencies", "*", "1.4.0-beta.1", "resolution=ancestor_lookup"},
		{"hoisted wildcard peer", "peerDependencies", "*", "1.4.0", "peer && resolution=ancestor_lookup"},
		{"hoisted empty selector", "dependencies", "", "1.4.0", "resolution=ancestor_lookup"},
		{"hoisted major peer", "peerDependencies", "1", "1.4.0", "peer && resolution=ancestor_lookup && constraint=(1)"},
		{"hoisted major leading zero", "dependencies", "01", "1.4.0", "resolution=ancestor_lookup && constraint=(01)"},
		{"hoisted partial tilde", "dependencies", "~1.2", "1.2.9", "resolution=ancestor_lookup && constraint=(~1.2)"},
		{"hoisted peer", "peerDependencies", "^1.2.0", "1.2.0", "peer && resolution=ancestor_lookup && constraint=(^1.2.0)"},
		{"hoisted optional", "optionalDependencies", "^1.2.0", "1.2.0", "optional && resolution=ancestor_lookup && constraint=(^1.2.0)"},
		{"hoisted leading zero", "dependencies", "^01.0.0", "1.2.0", "resolution=ancestor_lookup && constraint=(^01.0.0)"},
		{"hoisted partial", "dependencies", "^1", "1.2.0", "resolution=ancestor_lookup && constraint=(^1)"},
		{"hoisted upper bound overflow", "dependencies", "^9007199254740991.0.0", "9007199254740991.0.0", "resolution=ancestor_lookup && constraint=(^9007199254740991.0.0)"},
		{"hoisted prerelease", "dependencies", "^1.2.0-alpha", "1.2.0-beta", "resolution=ancestor_lookup && constraint=(^1.2.0-alpha)"},
		{"different name", "dependencies", "^1.2.0", "1.2.0", "alias=unverified && constraint=(^1.2.0)"},
		{"symlink", "dependencies", "^1.2.0", "1.2.0", "constraint=(^1.2.0)"},
		{"leading zero", "dependencies", "^01.0.0", "1.2.0", "constraint=(^01.0.0)"},
		{"upper bound overflow", "dependencies", "^9007199254740991.0.0", "9007199254740991.0.0", "constraint=(^9007199254740991.0.0)"},
		{"invalid installed version", "dependencies", "^1.0.0", "1.02.0", "constraint=(^1.0.0)"},
		{"partial", "dependencies", "^1", "1.2.0", "constraint=(^1)"},
		{"unknown", "dependencies", "^broken", "1.2.0", "constraint=(^broken)"},
		{"not a version", "dependencies", "^1.0.0", "local", "constraint=(^1.0.0)"},
		{"build metadata", "dependencies", "^1.0.0", "1.2.0+build", "constraint=(^1.0.0)"},
		{"prerelease", "dependencies", "^1.2.0-alpha", "1.2.0-beta", "constraint=(^1.2.0-alpha)"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			parent := InstalledRecord{
				Component:    model.Component{ID: "a", Name: "parent", Evidence: []model.Evidence{{InputPath: "parent"}}},
				Metadata:     []byte(fmt.Sprintf(`{%q:{"leaf":%q}}`, tc.field, tc.spec)),
				MetadataPath: base + "parent/package.json",
			}
			child := InstalledRecord{
				Component: model.Component{ID: "b", Name: "leaf", Version: tc.version},
				Metadata:  []byte("{}"), MetadataPath: nested,
			}
			aliases := map[string]string{}
			switch tc.label {
			case "different name":
				child.Component.Name = "other"
			case "symlink":
				child.MetadataPath = "another/node_modules/leaf/package.json"
				aliases[nested] = child.MetadataPath
			}
			if strings.HasPrefix(tc.label, "hoisted") {
				child.MetadataPath = base + "leaf/package.json"
			}
			var doc model.Document
			LinkInstalledDependencies(&doc, []InstalledRecord{parent, child}, aliases, nil)
			if len(doc.Edges) != 1 {
				t.Fatalf("edges=%v issues=%v", doc.Edges, doc.Coverage.Issues)
			}
			e := doc.Edges[0]
			if e.From != "a" || e.To != "b" || e.Kind != "depends_on" || e.Condition != tc.want ||
				e.Evidence.InputPath != "parent" || e.Evidence.Pointer != "/"+tc.field+"/leaf" {
				t.Fatalf("got %+v, want condition %q with requester evidence", e, tc.want)
			}
		})
	}
}
