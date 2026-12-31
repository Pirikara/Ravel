package maven

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
)

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Type       string `xml:"type"`
	Classifier string `xml:"classifier"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
}

type pomDocument struct {
	Plugins []runtimePlugin `xml:"build>plugins>plugin"`
	SCM     struct {
		URL                 string `xml:"url"`
		Connection          string `xml:"connection"`
		DeveloperConnection string `xml:"developerConnection"`
	} `xml:"scm"`
	Licenses []struct {
		Name string `xml:"name"`
		URL  string `xml:"url"`
	} `xml:"licenses>license"`
	XMLName      xml.Name        `xml:"project"`
	GroupID      string          `xml:"groupId"`
	ArtifactID   string          `xml:"artifactId"`
	Version      string          `xml:"version"`
	Packaging    string          `xml:"packaging"`
	Dependencies []pomDependency `xml:"dependencies>dependency"`
	Management   []pomDependency `xml:"dependencyManagement>dependencies>dependency"`
	Modules      []string        `xml:"modules>module"`
	Properties   pomProperties   `xml:"properties"`
	Parent       struct {
		GroupID      string  `xml:"groupId"`
		ArtifactID   string  `xml:"artifactId"`
		Version      string  `xml:"version"`
		RelativePath *string `xml:"relativePath"`
	} `xml:"parent"`
	Repositories []struct {
		URL             string `xml:"url"`
		ReleasesEnabled string `xml:"releases>enabled"`
	} `xml:"repositories>repository"`
	Profiles []struct {
		ID string `xml:"id"`
	} `xml:"profiles>profile"`
}

type pomProperties map[string]string

func (p *pomProperties) UnmarshalXML(decoder *xml.Decoder, start xml.StartElement) error {
	values := pomProperties{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch element := token.(type) {
		case xml.StartElement:
			var value string
			if err := decoder.DecodeElement(&value, &element); err != nil {
				return err
			}
			values[element.Name.Local] = strings.TrimSpace(value)
		case xml.EndElement:
			if element.Name == start.Name {
				*p = values
				return nil
			}
		}
	}
}

func (pom pomDocument) localProperties() pomProperties {
	properties := pom.Properties
	if properties == nil {
		properties = pomProperties{}
	}
	if version := strings.TrimSpace(pom.Version); version != "" {
		properties["project.version"] = version
		properties["pom.version"] = version
	} else if version := strings.TrimSpace(pom.Parent.Version); version != "" {
		properties["project.version"] = version
		properties["pom.version"] = version
	}
	if group := strings.TrimSpace(pom.GroupID); group != "" {
		properties["project.groupId"] = group
		properties["pom.groupId"] = group
	} else if group := strings.TrimSpace(pom.Parent.GroupID); group != "" {
		properties["project.groupId"] = group
		properties["pom.groupId"] = group
	}
	return properties
}

// collectSinglePOM records directly declared coordinates and unresolved version
// requirements without treating a range or a property as a selected version. Maven's
// selected transitive graph requires the opt-in resolver and is not inferred.
func collectSinglePOM(file, project, scanRoot string) (model.Document, error) {
	pom, data, err := readPOM(file)
	if err != nil {
		return model.Document{}, err
	}
	doc := common.NewDocument(file, project, "maven", data)
	pomEvidence := common.NewEvidenceSource(file, "maven-pom", data)
	doc.Root = pomRootIdentity(file, pom, data)
	if doc.Root != nil {
		for _, source := range []struct{ field, value string }{{"url", pom.SCM.URL}, {"connection", pom.SCM.Connection}, {"developerConnection", pom.SCM.DeveloperConnection}} {
			value := strings.TrimSpace(source.value)
			for _, prefix := range []string{"scm:git:", "scm:hg:", "scm:svn:"} {
				value = strings.TrimPrefix(value, prefix)
			}
			e := common.Evidence(file, "maven-pom", "/scm/"+source.field, data)
			common.AddDevelopment(&doc, "root", value, "declared", e)
		}
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "transitive_graph_unavailable"})
	if len(pom.Modules) > 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "multi_module_scope_root", Name: file})
	}
	if pom.Parent.GroupID != "" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "maven_inherited_dependencies_unavailable"})
	}
	if len(pom.Profiles) > 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "maven_profiles_unresolved"})
	}
	properties := pom.localProperties()
	recordPluginRuntimes(&doc, pom.Plugins, properties, pomEvidence)
	managed, managementIssues := localPOMManagement(pom.Management, properties, pomEvidence)
	doc.Coverage.Issues = append(doc.Coverage.Issues, managementIssues...)
	addLocalModelManagement(&doc, file, scanRoot, pom, properties, managed, len(managementIssues) == 0)
	coordinateCounts := map[string]int{}
	for _, dep := range pom.Dependencies {
		if strings.TrimSpace(dep.Scope) == "import" {
			continue
		}
		group, groupOK := expandPOMValue(strings.TrimSpace(dep.GroupID), properties)
		artifact, artifactOK := expandPOMValue(strings.TrimSpace(dep.ArtifactID), properties)
		if groupOK && artifactOK && group != "" && artifact != "" {
			coordinate := strings.Join([]string{group, artifact, strings.TrimSpace(dep.Type), strings.TrimSpace(dep.Classifier)}, "\x00")
			coordinateCounts[coordinate]++
		}
	}
	reportedDuplicates := map[string]bool{}
	for i, dep := range pom.Dependencies {
		dep, managedEvidence := applyPOMManagement(dep, managed, properties)
		group, groupOK := expandPOMValue(strings.TrimSpace(dep.GroupID), properties)
		artifact, artifactOK := expandPOMValue(strings.TrimSpace(dep.ArtifactID), properties)
		version, versionOK := expandPOMValue(strings.TrimSpace(dep.Version), properties)
		name := group + ":" + artifact
		if strings.TrimSpace(dep.Scope) == "import" {
			continue // imported BOM controls versions; it is not a runtime dependency
		}
		versionOmitted := strings.TrimSpace(dep.Version) == ""
		if !groupOK || !artifactOK || group == "" || artifact == "" || strings.ContainsAny(group+artifact, "$<> ") {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: name})
			continue
		}
		typ := strings.TrimSpace(dep.Type)
		classifier := strings.TrimSpace(dep.Classifier)
		if strings.ContainsAny(typ+classifier, "$<> ") {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: name})
			continue
		}
		coordinate := strings.Join([]string{group, artifact, typ, classifier}, "\x00")
		if coordinateCounts[coordinate] > 1 {
			if !reportedDuplicates[coordinate] {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "duplicate_spec", Name: name})
				reportedDuplicates[coordinate] = true
			}
			continue
		}
		key := strings.Join([]string{group, artifact, version, typ, classifier}, "\x00")
		ref := "maven:" + common.ID(key)
		ev := pomEvidence.At(fmt.Sprintf("/dependencies/%d", i))
		ev.Method = "manifest-declaration"
		evidence := []model.Evidence{ev}
		if managedEvidence.InputPath != "" {
			evidence = append(evidence, managedEvidence)
		}
		condition := ""
		scope := strings.TrimSpace(dep.Scope)
		if scope != "" && scope != "compile" {
			condition = "scope=" + scope
		}
		optional := strings.TrimSpace(dep.Optional)
		if optional != "" && optional != "true" && optional != "false" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: name})
			continue
		}
		if optional == "true" {
			if condition != "" {
				condition += " && "
			}
			condition += "optional=true"
		}
		if condition != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: name})
		}
		if versionOmitted || !versionOK || !mavenExactVersion(version) {
			if !versionOmitted {
				if condition != "" {
					condition += " && "
				}
				condition += "versionRequirement=" + version
			}
			version = ""
			doc.Coverage.Issues = append(doc.Coverage.Issues,
				model.Issue{Code: "unresolved_dependency", Name: name},
				model.Issue{Code: "version_unresolved", Name: name})
		}
		doc.Components = append(doc.Components, model.Component{
			ID: ref, Kind: "package", Name: name, Version: version, Evidence: evidence,
			PURL:      mavenPURL(group, artifact, version, typ, classifier),
			PURLBasis: "ecosystem_inferred",
		})
		doc.Edges = append(doc.Edges, model.Edge{From: "root", To: ref, Kind: "direct", Condition: condition, Evidence: ev})
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: name})
	}
	common.Finalize(&doc)
	return doc, nil
}

func readPOM(file string) (pomDocument, []byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return pomDocument{}, nil, err
	}
	defer f.Close()
	const maxPOM = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxPOM+1))
	if err != nil {
		return pomDocument{}, nil, err
	}
	if len(data) > maxPOM {
		return pomDocument{}, nil, fmt.Errorf("pom.xml exceeded size limit")
	}
	var pom pomDocument
	if err := xml.Unmarshal(data, &pom); err != nil {
		return pomDocument{}, nil, fmt.Errorf("invalid pom.xml: %w", err)
	}
	if pom.XMLName.Local != "project" {
		return pomDocument{}, nil, fmt.Errorf("invalid pom.xml: expected project root")
	}
	return pom, data, nil
}

func pomRootIdentity(file string, pom pomDocument, data []byte) *model.ProjectIdentity {
	properties := pom.Properties
	if properties == nil {
		properties = pomProperties{}
	}
	group := strings.TrimSpace(pom.GroupID)
	if group == "" {
		group = strings.TrimSpace(pom.Parent.GroupID)
	}
	version := strings.TrimSpace(pom.Version)
	if version == "" {
		version = strings.TrimSpace(pom.Parent.Version)
	}
	properties["project.groupId"] = group
	properties["pom.groupId"] = group
	properties["project.version"] = version
	properties["pom.version"] = version
	group, groupOK := expandPOMValue(group, properties)
	artifact, artifactOK := expandPOMValue(strings.TrimSpace(pom.ArtifactID), properties)
	if !groupOK || !artifactOK || group == "" || artifact == "" || strings.ContainsAny(group+artifact, "$<> \t\r\n") {
		return nil
	}
	version, versionOK := expandPOMValue(version, properties)
	if !versionOK || !mavenExactVersion(version) {
		version = ""
	}
	evidence := common.Evidence(file, "maven-pom", "/", data)
	evidence.Method = "manifest-declaration"
	var licenses []model.LicenseDeclaration
	for i, l := range pom.Licenses {
		e := evidence
		e.Pointer = fmt.Sprintf("/licenses/license/%d/name", i)
		licenses = append(licenses, licensing.Declare(l.Name, "license", e)...)
		e.Pointer = fmt.Sprintf("/licenses/license/%d/url", i)
		licenses = append(licenses, licensing.Declare(l.URL, "url", e)...)
	}
	return &model.ProjectIdentity{Name: group + ":" + artifact, Version: version, Evidence: evidence, Licenses: licenses}
}

func mavenExactVersion(version string) bool {
	if version == "" || strings.ContainsAny(version, "${}[](),+* ") {
		return false
	}
	return version != "LATEST" && version != "RELEASE"
}

func expandPOMValue(value string, properties pomProperties) (string, bool) {
	const maxValue = 4096
	if len(value) > maxValue {
		return value, false
	}
	for range 16 {
		start := strings.Index(value, "${")
		if start < 0 {
			return value, true
		}
		end := strings.IndexByte(value[start+2:], '}')
		if end < 0 {
			return value, false
		}
		end += start + 2
		replacement, found := properties[value[start+2:end]]
		if !found || replacement == "" || len(value)-(end+1-start)+len(replacement) > maxValue {
			return value, false
		}
		value = value[:start] + replacement + value[end+1:]
	}
	return value, false
}

func mavenPURL(group, artifact, version, typ, classifier string) string {
	qualifiers := packageurl.Qualifiers{}
	if typ != "" && typ != "jar" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "type", Value: typ})
	}
	if classifier != "" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "classifier", Value: classifier})
	}
	return packageurl.NewPackageURL("maven", group, artifact, version, qualifiers, "").ToString()
}
