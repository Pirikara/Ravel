package maven

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPOMLocalManagementDefaultsAndOverrides(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pom.xml")
	input := `<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>app</artifactId><version>1</version>
<properties><release>2.0</release><alias>${release}</alias></properties>
<dependencyManagement><dependencies>
<dependency><groupId>test</groupId><artifactId>core</artifactId><version>1.0</version><scope>runtime</scope></dependency>
<dependency><groupId>test</groupId><artifactId>tools</artifactId><version>${alias}</version><scope>provided</scope></dependency>
<dependency><groupId>test</groupId><artifactId>classified</artifactId><version>1.0</version></dependency>
<dependency><groupId>test</groupId><artifactId>classified</artifactId><version>${release}</version><classifier>tests</classifier></dependency>
<dependency><groupId>test</groupId><artifactId>unused</artifactId><version>9</version></dependency>
</dependencies></dependencyManagement><dependencies>
<dependency><groupId>test</groupId><artifactId>core</artifactId><version>3.0</version></dependency>
<dependency><groupId>test</groupId><artifactId>tools</artifactId><scope>test</scope></dependency>
<dependency><groupId>test</groupId><artifactId>classified</artifactId><type>jar</type><classifier>tests</classifier></dependency>
</dependencies></project>`
	if err := os.WriteFile(file, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := CollectPOM(file, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 3 || len(doc.Edges) != 3 {
		t.Fatalf("management leaked into inventory: %#v", doc)
	}
	conditions := map[string]string{}
	for _, edge := range doc.Edges {
		conditions[edge.To] = edge.Condition
	}
	want := map[string]string{"test:core": "3.0|scope=runtime", "test:tools": "2.0|scope=test", "test:classified": "2.0|"}
	for _, component := range doc.Components {
		if got := component.Version + "|" + conditions[component.ID]; got != want[component.Name] {
			t.Fatalf("wrong default/override: %s %s", component.Name, got)
		}
		if len(component.Evidence) != 2 || component.Evidence[0].InputDigest == "" || !strings.HasPrefix(component.Evidence[1].Pointer, "/dependencyManagement/") {
			t.Fatal("missing declaration evidence")
		}
	}
}

func TestPOMUnmatchedAndUnavailableManagementStayUnknown(t *testing.T) {
	for _, tc := range []struct{ name, managed, dependency string }{
		{"different classifier", `<dependency><groupId>test</groupId><artifactId>core</artifactId><version>1</version><classifier>tests</classifier></dependency>`, ""},
		{"different type", `<dependency><groupId>test</groupId><artifactId>core</artifactId><version>1</version><type>pom</type></dependency>`, ""},
		{"unavailable BOM", `<dependency><groupId>test</groupId><artifactId>bom</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>`, ""},
		{"duplicate management", `<dependency><groupId>test</groupId><artifactId>core</artifactId><version>1</version></dependency><dependency><groupId>test</groupId><artifactId>core</artifactId><version>2</version><type>jar</type></dependency>`, ""},
		{"unresolved property", `<dependency><groupId>test</groupId><artifactId>core</artifactId><version>${external}</version></dependency>`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pom.xml")
			input := `<project><dependencyManagement><dependencies>` + tc.managed + `</dependencies></dependencyManagement><dependencies><dependency><groupId>test</groupId><artifactId>core</artifactId>` + tc.dependency + `</dependency></dependencies></project>`
			if err := os.WriteFile(file, []byte(input), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := CollectPOM(file, "test")
			if err != nil || len(doc.Components) != 1 || doc.Components[0].Version != "" || strings.Contains(doc.Components[0].PURL, "@") {
				t.Fatalf("unavailable default asserted: %#v %v", doc, err)
			}
		})
	}
}

func writeManagementPOM(t *testing.T, file, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("<project>"+body+"</project>"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPOMUsesParentManagementWithinScanRoot(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "pom.xml")
	child := filepath.Join(root, "app", "pom.xml")
	writeManagementPOM(t, parent, `<groupId>test</groupId><artifactId>parent</artifactId><version>1.0</version><packaging>pom</packaging>
<dependencyManagement><dependencies><dependency><groupId>test</groupId><artifactId>core</artifactId><version>2.0</version></dependency></dependencies></dependencyManagement>`)
	for _, tc := range []struct {
		name, parentName, relative, scope, version string
	}{
		{"matching parent", "parent", "", root, "2.0"},
		{"outside scan root", "parent", "", filepath.Dir(child), ""},
		{"different parent coordinates", "different", "", root, ""},
		{"relative parent disabled", "parent", "<relativePath/>", root, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeManagementPOM(t, child, `<parent><groupId>test</groupId><artifactId>`+tc.parentName+
				`</artifactId><version>1.0</version>`+tc.relative+`</parent><artifactId>child</artifactId>
<dependencies><dependency><groupId>test</groupId><artifactId>core</artifactId></dependency></dependencies>`)
			doc, err := CollectPOMWithin(child, "test", tc.scope)
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 1 || doc.Components[0].Version != tc.version {
				t.Fatalf("wrong parent default: %#v", doc.Components)
			}
			if tc.version != "" {
				evidence := doc.Components[0].Evidence
				if len(evidence) != 2 || evidence[1].InputPath != parent || evidence[1].InputDigest == "" {
					t.Fatalf("missing parent evidence: %#v", evidence)
				}
			}
		})
	}
}

func TestPOMBOMManagementRespectsImportOrder(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "pom.xml")
	bom := func(name string) string {
		return filepath.Join(root, "repo", "test", name, "1", name+"-1.pom")
	}
	for name, version := range map[string]string{"alpha": "2.0", "beta": "3.0"} {
		writeManagementPOM(t, bom(name), `<groupId>test</groupId><artifactId>`+name+
			`</artifactId><version>1</version><packaging>pom</packaging>
<dependencyManagement><dependencies><dependency><groupId>test</groupId><artifactId>core</artifactId><version>`+version+
			`</version></dependency></dependencies></dependencyManagement>`)
	}
	importBOM := func(name string) string {
		return `<dependency><groupId>test</groupId><artifactId>` + name + `</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>`
	}
	for _, tc := range []struct{ first, second, version string }{
		{"alpha", "beta", "2.0"},
		{"beta", "alpha", "3.0"},
		{"missing", "alpha", ""},
		{"alpha", "missing", "2.0"},
	} {
		t.Run(tc.first+"/"+tc.second, func(t *testing.T) {
			writeManagementPOM(t, project, `<repositories><repository><url>file://${project.basedir}/repo</url></repository></repositories>
<dependencyManagement><dependencies>`+importBOM(tc.first)+importBOM(tc.second)+`</dependencies></dependencyManagement>
<dependencies><dependency><groupId>test</groupId><artifactId>core</artifactId></dependency></dependencies>`)
			doc, err := CollectPOM(project, "test")
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Components) != 1 || doc.Components[0].Version != tc.version {
				t.Fatalf("wrong imported default: %#v", doc.Components)
			}
			if tc.version != "" {
				evidence := doc.Components[0].Evidence
				if len(evidence) != 2 || evidence[1].InputPath != bom(tc.first) {
					t.Fatalf("wrong BOM evidence: %#v", evidence)
				}
			}
		})
	}
}
