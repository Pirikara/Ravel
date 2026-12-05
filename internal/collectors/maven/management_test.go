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
