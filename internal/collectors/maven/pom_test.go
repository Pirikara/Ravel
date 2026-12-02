package maven

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestPOMUnresolvedVersionDeclarations(t *testing.T) {
	file := filepath.Join("..", "..", "..", "testdata", "fixtures", "maven-version-requirements", "pom.xml")
	doc, err := CollectPOM(file, "test")
	if err != nil || len(doc.Components) != 4 || len(doc.Edges) != 4 || doc.Coverage.GraphState != "partial" {
		t.Fatalf("version declarations lost: %#v %v", doc, err)
	}
	conditions := map[string]string{}
	for _, edge := range doc.Edges {
		conditions[edge.To] = edge.Condition
	}
	for _, c := range doc.Components {
		if c.Name == "org.example:pinned" {
			if c.Version != "1.2.3" || c.PURL != "pkg:maven/org.example/pinned@1.2.3" {
				t.Fatalf("exact property expansion changed: %#v", c)
			}
			continue
		}
		if c.Version != "" || strings.Contains(c.PURL, "@") || !strings.Contains(conditions[c.ID], "versionRequirement=") || c.Evidence[0].InputDigest == "" {
			t.Fatalf("unresolved version asserted exact: %#v condition=%q", c, conditions[c.ID])
		}
		if c.Name == "org.example:minimum" && conditions[c.ID] != "versionRequirement=[2.0,)" {
			t.Fatal("range lost")
		}
		if c.Name == "org.example:inherited" && conditions[c.ID] != "scope=test && versionRequirement=${parent.library.version}" {
			t.Fatal("unresolved property or scope lost")
		}
	}
}

func TestExpandPOMValue(t *testing.T) {
	properties := pomProperties{"release": "3.2.1", "alias": "${release}", "cycle": "${cycle}", "large": strings.Repeat("x", 5000)}
	for _, tc := range []struct {
		input string
		want  string
		ok    bool
	}{
		{"${alias}", "3.2.1", true},
		{"v${release}-final", "v3.2.1-final", true},
		{"${unknown}", "${unknown}", false},
		{"${cycle}", "${cycle}", false},
		{"${large}", "${large}", false},
	} {
		got, ok := expandPOMValue(tc.input, properties)
		if ok != tc.ok || got != tc.want {
			t.Errorf("expandPOMValue(%q) = %q, %t; want %q, %t", tc.input, got, ok, tc.want, tc.ok)
		}
	}
}
