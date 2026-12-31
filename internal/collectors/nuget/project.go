package nuget

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// IsProject identifies supported .NET project files by extension.
func IsProject(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".csproj", ".fsproj", ".vbproj":
		return true
	}
	return false
}

type projectXML struct {
	XMLName    xml.Name `xml:"Project"`
	SDK        string   `xml:"Sdk,attr"`
	Properties []struct {
		Condition string `xml:"Condition,attr"`
		Values    []struct {
			XMLName   xml.Name
			Condition string `xml:"Condition,attr"`
			Value     string `xml:",chardata"`
			InnerXML  string `xml:",innerxml"`
		} `xml:",any"`
	} `xml:"PropertyGroup"`
	Groups []struct {
		Condition string        `xml:"Condition,attr"`
		Items     []projectItem `xml:",any"`
	} `xml:"ItemGroup"`
	Imports      []struct{} `xml:"Import"`
	Choices      []struct{} `xml:"Choose"`
	ImportGroups []struct{} `xml:"ImportGroup"`
	SDKElements  []struct{} `xml:"Sdk"`
	ItemDefaults []struct{} `xml:"ItemDefinitionGroup"`
	Targets      []struct{} `xml:"Target"`
}

type projectItem struct {
	OtherAttrs []xml.Attr `xml:",any,attr"`
	XMLName    xml.Name
	Include    string `xml:"Include,attr"`
	Exclude    string `xml:"Exclude,attr"`
	Update     string `xml:"Update,attr"`
	Remove     string `xml:"Remove,attr"`
	Condition  string `xml:"Condition,attr"`
	Version    string `xml:"Version,attr"`
	Override   string `xml:"VersionOverride,attr"`
	Private    string `xml:"PrivateAssets,attr"`
	Metadata   []struct {
		XMLName   xml.Name
		Condition string `xml:"Condition,attr"`
		Text      string `xml:",chardata"`
	} `xml:",any"`
}

type declaration struct {
	name, version, override, condition string
	private, global                    bool
	evidence                           model.Evidence
	updated                            *model.Evidence
}

// Count across the entire project, including imported props. A reference
// may select multiple conditional versions, so budget output separately.
const maxProjectItems = 8192

type projectInputs struct {
	propertyEvidence map[string]model.Evidence
	scopeUnsupported bool
	scopeComparisons int
	props            map[string]string
	versions         map[string][]declaration
	references       []declaration
	doc              model.Document
	items            int
}

func (p *projectInputs) issue(code, name string) {
	p.doc.Coverage.Issues = append(p.doc.Coverage.Issues, model.Issue{Code: code, Name: name})
	if code == "msbuild_evaluation_unavailable" {
		p.scopeUnsupported = true
	}
}

// Find each conventional props file independently. MSBuild does not
// automatically merge the nearest file with same-named ancestors.
func nearestProps(dir, root, name string) (string, error) {
	for {
		file := filepath.Join(dir, name)
		_, err := os.Lstat(file)
		if err == nil {
			return file, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		if dir == root || filepath.Dir(dir) == dir {
			return "", nil
		}
		dir = filepath.Dir(dir)
	}
}

// Recognize only the conventional first import of a same-named ancestor.
// The expression is matched as text. No general MSBuild evaluation occurs.
func importsParentProps(input []byte, name string) bool {
	if name != "Directory.Build.props" && name != "Directory.Packages.props" {
		return false
	}
	dec := xml.NewDecoder(bytes.NewReader(input))
	root := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !root {
			root = true
			continue
		}
		if el.Name.Local != "Import" || len(el.Attr) != 1 || el.Attr[0].Name.Local != "Project" {
			return false
		}
		value := strings.ReplaceAll(el.Attr[0].Value, " ", "")
		return value == "$([MSBuild]::GetPathOfFileAbove('"+name+"','$(MSBuildThisFileDirectory)../'))"
	}
}

func readProjectXML(file string) (projectXML, []byte, error) {
	info, err := os.Lstat(file)
	if err != nil {
		return projectXML{}, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPackagesConfigBytes {
		return projectXML{}, nil, fmt.Errorf("invalid NuGet project input %s", file)
	}
	f, err := os.Open(file)
	if err != nil {
		return projectXML{}, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPackagesConfigBytes+1))
	if err != nil {
		return projectXML{}, nil, err
	}
	if len(data) > maxPackagesConfigBytes {
		return projectXML{}, nil, fmt.Errorf("oversized NuGet project input %s", file)
	}
	var project projectXML
	input := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if err := xml.Unmarshal(input, &project); err != nil {
		return projectXML{}, nil, fmt.Errorf("invalid project XML %s: %w", file, err)
	}
	return project, data, nil
}

func (p *projectInputs) read(file, root string, depth int) error {
	project, data, err := readProjectXML(file)
	if err != nil {
		return err
	}
	input := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	dir, name := filepath.Dir(file), filepath.Base(file)
	if len(project.Imports) == 1 && dir != root && depth < 8 && importsParentProps(input, name) {
		parent, err := nearestProps(filepath.Dir(dir), root, name)
		if err != nil {
			return err
		}
		if parent != "" {
			if err := p.read(parent, root, depth+1); err != nil {
				return err
			}
			project.Imports = nil
		}
	}
	source := common.NewEvidenceSource(file, "nuget-project", data)
	if file != p.doc.Source {
		p.doc.Sources = append(p.doc.Sources, file)
	}
	if len(project.Imports)+len(project.Choices) > 0 {
		p.issue("msbuild_evaluation_unavailable", filepath.Base(file))
	}
	if len(project.ImportGroups)+len(project.SDKElements)+len(project.ItemDefaults)+len(project.Targets) > 0 ||
		project.SDK != "" && !strings.EqualFold(project.SDK, "Microsoft.NET.Sdk") {
		p.scopeUnsupported = true
	}
	for i, group := range project.Properties {
		for _, field := range group.Values {
			key := strings.ToLower(field.XMLName.Local)
			delete(p.propertyEvidence, key)
			if group.Condition != "" || field.Condition != "" {
				p.props[key] = "?"
			} else {
				p.props[key] = strings.TrimSpace(field.Value)
				if !strings.Contains(field.InnerXML, "<") {
					evidence := source.At(fmt.Sprintf("/Project/PropertyGroup/%d/%s", i, field.XMLName.Local))
					evidence.Method = "manifest-analysis"
					p.propertyEvidence[key] = evidence
				}
			}
		}
	}
	for i, group := range project.Groups {
		positions := map[string]int{}
		for _, item := range group.Items {
			kind := item.XMLName.Local
			j := positions[kind]
			positions[kind]++
			if kind != "PackageVersion" && kind != "PackageReference" && kind != "GlobalPackageReference" {
				continue
			}
			p.items++
			if p.items > maxProjectItems || len(group.Condition)+len(item.Condition) > 2048 {
				return fmt.Errorf("NuGet project declaration limit exceeded in %s", file)
			}
			edit := item.Update != "" || item.Remove != ""
			if edit && (item.Include != "" || item.Exclude != "" || item.Update != "" && item.Remove != "") {
				return fmt.Errorf("conflicting NuGet item operations in %s", file)
			}
			if !edit && !configID.MatchString(item.Include) {
				p.issue("msbuild_evaluation_unavailable", kind)
				continue
			}
			if item.Exclude != "" {
				excluded, ok := literalIDs(item.Exclude)
				if !ok {
					p.issue("msbuild_evaluation_unavailable", item.Include)
					continue
				}
				if excluded[strings.ToLower(item.Include)] {
					continue
				}
			}
			ev := source.At(fmt.Sprintf("/Project/ItemGroup/%d/%s/%d", i, kind, j))
			ev.Method = "manifest-analysis"
			d := declaration{name: item.Include, version: item.Version, override: item.Override, global: kind == "GlobalPackageReference", evidence: ev}
			private := item.Private
			for _, field := range item.Metadata {
				var value *string
				switch field.XMLName.Local {
				case "Version":
					value = &d.version
				case "VersionOverride":
					value = &d.override
				case "PrivateAssets":
					value = &private
				default:
					continue
				}
				if field.Condition != "" || *value != "" {
					*value = "?"
				} else {
					*value = strings.TrimSpace(field.Text)
				}
			}
			d.private = d.global || strings.EqualFold(private, "all")
			for _, test := range []string{group.Condition, item.Condition} {
				if test != "" {
					d.condition = joinConditions(d.condition, "msbuild="+test)
				}
			}
			if edit {
				if err := p.edit(kind, item, d, private); err != nil {
					return err
				}
			} else if kind == "PackageVersion" {
				key := strings.ToLower(d.name)
				p.versions[key] = append(p.versions[key], d)
			} else {
				p.references = append(p.references, d)
			}
		}
	}
	return nil
}

func literalIDs(value string) (map[string]bool, bool) {
	if strings.Count(value, ";") >= maxProjectItems {
		return nil, false
	}
	ids := map[string]bool{}
	for _, name := range strings.Split(value, ";") {
		name = strings.TrimSpace(name)
		if !configID.MatchString(name) {
			return nil, false
		}
		ids[strings.ToLower(name)] = true
	}
	return ids, true
}

// Only existing items of the same kind are affected. A later Include
// creates a new declaration even if an earlier Remove matched its name.
func (p *projectInputs) edit(kind string, item projectItem, change declaration, private string) error {
	ids, ok := literalIDs(item.Update + item.Remove)
	if !ok {
		return fmt.Errorf("NuGet %s selector requires MSBuild evaluation in %s", kind, change.evidence.InputPath)
	}
	if change.condition != "" {
		p.issue("msbuild_evaluation_unavailable", kind)
	}
	apply := func(items []declaration) ([]declaration, error) {
		kept := items[:0]
		for _, d := range items {
			if d.global == change.global && ids[strings.ToLower(d.name)] {
				if item.Remove != "" {
					if change.condition == "" {
						continue
					}
					if len(d.condition)+len(change.condition) > 2048 {
						return nil, fmt.Errorf("NuGet project condition limit exceeded in %s", change.evidence.InputPath)
					}
					condition := strings.TrimPrefix(change.condition, "msbuild=")
					condition = strings.ReplaceAll(condition, " && msbuild=", ") And (")
					d.condition = joinConditions(d.condition, "msbuild=!(("+condition+"))")
				} else if change.condition != "" {
					d.version, d.override, d.private = "?", "?", d.global
				} else {
					if change.version != "" {
						d.version = change.version
					}
					if change.override != "" {
						d.override = change.override
					}
					if private != "" {
						d.private = change.private
					}
				}
				d.updated = &change.evidence
			}
			kept = append(kept, d)
		}
		return kept, nil
	}
	var err error
	if kind == "PackageVersion" {
		for key := range ids {
			p.versions[key], err = apply(p.versions[key])
			if err != nil {
				return err
			}
		}
	} else {
		p.references, err = apply(p.references)
	}
	return err
}

func joinConditions(a, b string) string {
	if a == "" || a == b {
		return b
	}
	if b == "" {
		return a
	}
	return a + " && " + b
}

var projectVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
var projectProperty = regexp.MustCompile(`\$\(([A-Za-z_][A-Za-z0-9_.-]*)\)`)
var projectRange = regexp.MustCompile(`^[0-9a-zA-Z*.+,()\[\] -]{1,128}$`)

// Only interpolate literal version properties. Never invoke MSBuild or
// resolve environment variables, functions, imports or property chains.
func (p *projectInputs) requirement(raw string) string {
	if len(raw) > 512 {
		return ""
	}
	value := projectProperty.ReplaceAllStringFunc(raw, func(token string) string {
		v := p.props[strings.ToLower(token[2:len(token)-1])]
		if len(v) > 128 || !projectVersion.MatchString(v) {
			return "?"
		}
		return v
	})
	value = strings.TrimSpace(value)
	if projectRange.MatchString(value) && strings.ContainsAny(value, "0123456789*") {
		return value
	}
	return ""
}

func (p *projectInputs) emit(ref declaration, managed *declaration, version, tfm string, scopeEvidence ...model.Evidence) {
	condition := ref.condition
	evidence := []model.Evidence{ref.evidence}
	if ref.updated != nil {
		evidence = append(evidence, *ref.updated)
	}
	if managed != nil {
		evidence = append(evidence, managed.evidence)
		if managed.updated != nil {
			evidence = append(evidence, *managed.updated)
		}
		condition = joinConditions(condition, managed.condition)
	}
	evidence = append(evidence, scopeEvidence...)
	if condition != "" {
		p.issue("conditional_graph", ref.name)
	}
	if tfm != "" {
		condition = joinConditions("tfm="+tfm, condition)
	}
	spec := p.requirement(version)
	// A bare NuGet number is an inclusive lower bound. Only [v] pins a release.
	exact := ""
	if strings.HasPrefix(spec, "[") && strings.HasSuffix(spec, "]") {
		if v := strings.TrimSpace(spec[1 : len(spec)-1]); projectVersion.MatchString(v) {
			exact = v
		}
	}
	context := "nuget=declared"
	if spec != "" {
		context += ";requirement=" + spec
	} else if version != "" {
		p.issue("msbuild_evaluation_unavailable", ref.name)
		if len(version) <= 128 && projectProperty.FindString(version) == version {
			context += ";requirement-expression=" + version
		}
	}
	if ref.private {
		context += ";privateAssets=all"
	}
	if ref.global {
		context += ";global=true"
	}
	if exact == "" {
		p.issue("version_unresolved", ref.name)
	}
	p.issue("missing_source", ref.name)
	id := fmt.Sprintf("nuget-project:%d", len(p.doc.Components))
	c := model.Component{ID: id, Kind: "package", Name: ref.name, Version: exact, Platform: tfm, Context: context, Evidence: evidence}
	if exact != "" {
		c.PURL = packageurl.NewPackageURL("nuget", "", ref.name, exact, nil, "").ToString()
		c.PURLBasis = "ecosystem_inferred"
	}
	p.doc.Components = append(p.doc.Components, c)
	p.doc.Edges = append(p.doc.Edges, model.Edge{From: "root", To: id, Kind: "direct", Condition: condition, Evidence: ref.evidence})
}

// CollectProject records static direct declarations, never a restore result.
// The scan root bounds ancestor discovery for recursive repository scans.
func CollectProject(file, project, root string) (model.Document, error) {
	return collectProject(file, project, root, nil)
}

func collectProject(file, project, root string, declarations map[string]projectIdentity) (model.Document, error) {
	dir := filepath.Dir(file)
	root = filepath.Clean(root)
	rel, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return model.Document{}, fmt.Errorf("project outside scan root")
	}
	p := projectInputs{
		doc: common.NewDocument(file, project, "nuget", nil), props: map[string]string{},
		propertyEvidence: map[string]model.Evidence{}, versions: map[string][]declaration{},
	}
	for _, name := range []string{"Directory.Build.props", "Directory.Packages.props"} {
		path, err := nearestProps(dir, root, name)
		if err != nil {
			return model.Document{}, err
		}
		if path != "" {
			if err := p.read(path, root, 0); err != nil {
				return model.Document{}, err
			}
		}
	}
	if err := p.read(file, root, 0); err != nil {
		return model.Document{}, err
	}
	p.issue("transitive_graph_unavailable", filepath.Base(file))
	p.issue("nuget_restore_unverified", filepath.Base(file))
	tfm := p.props["targetframework"]
	if !configTFM.MatchString(tfm) || p.props["targetframeworks"] != "" {
		tfm = ""
	}
	mode := strings.ToLower(p.props["managepackageversionscentrally"])
	override := strings.ToLower(p.props["centralpackageversionoverrideenabled"])
	var targets []string
	if mode == "true" && p.propertyEvidence["managepackageversionscentrally"].InputPath != "" {
		targets = p.staticTargetFrameworks(dir, root)
	}
	ambiguous := make(map[string]bool)
	for key, versions := range p.versions {
		ambiguous[key] = ambiguousVersions(versions)
	}
	for _, ref := range p.references {
		if len(p.doc.Components) >= maxProjectItems {
			return model.Document{}, fmt.Errorf("NuGet project component limit exceeded in %s", file)
		}
		switch {
		case ref.global:
			p.emit(ref, nil, ref.version, tfm)
		case mode == "false" || mode == "":
			p.emit(ref, nil, ref.version, tfm)
		case mode != "true" || ref.version != "":
			p.issue("msbuild_evaluation_unavailable", ref.name)
			p.emit(ref, nil, "", tfm)
		case ref.override != "":
			if override != "" && override != "true" {
				p.issue("nuget_override_unavailable", ref.name)
				ref.override = ""
			}
			p.emit(ref, nil, ref.override, tfm)
		default:
			versions := p.versions[strings.ToLower(ref.name)]
			if len(versions) == 0 {
				p.issue("unresolved_dependency", ref.name)
				p.emit(ref, nil, "", tfm)
				continue
			}
			if scopes, ok := p.centralVersionScopes(ref, versions, targets); ok {
				if len(scopes) > maxProjectItems-len(p.doc.Components) {
					return model.Document{}, fmt.Errorf("NuGet project component limit exceeded in %s", file)
				}
				evidence := p.targetScopeEvidence(ref, versions)
				for _, scope := range scopes {
					var version string
					if scope.matches == 1 {
						version = scope.version.version
					} else if scope.matches > 1 {
						p.issue("ambiguous_dependency", ref.name)
					} else {
						p.issue("unresolved_dependency", ref.name)
					}
					p.emit(ref, scope.version, version, scope.framework, evidence...)
				}
				continue
			}
			// Repeated unconditional entries or repeated selectors cannot
			// establish a unique version. Do not choose by document order.
			if ambiguous[strings.ToLower(ref.name)] {
				p.issue("ambiguous_dependency", ref.name)
				p.emit(ref, nil, "", tfm)
				continue
			}
			if len(versions) > maxProjectItems-len(p.doc.Components) {
				return model.Document{}, fmt.Errorf("NuGet project component limit exceeded in %s", file)
			}
			for _, v := range versions {
				p.emit(ref, &v, v.version, tfm)
			}
		}
	}
	if declarations != nil {
		declarations[file] = identity(file, p.props)
	}
	common.Finalize(&p.doc)
	return p.doc, nil
}

func ambiguousVersions(versions []declaration) bool {
	if len(versions) < 2 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range versions {
		if v.condition == "" || seen[v.condition] {
			return true
		}
		seen[v.condition] = true
	}
	return false
}
