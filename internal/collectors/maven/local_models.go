package maven

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const maxLocalBOMs = 32

var mavenGroupPath = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$`)
var mavenPathPart = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

type pomCoordinate struct {
	group, artifact, version string
}

func (id pomCoordinate) literal() bool {
	return mavenGroupPath.MatchString(id.group) && mavenPathPart.MatchString(id.artifact) &&
		mavenPathPart.MatchString(id.version) && mavenExactVersion(id.version)
}

// A checked local model can supply defaults to dependencies declared in
// this project. Keep the first definition of a key, beginning with our own
// management, then the parent, then BOMs in import order.
func addLocalModelManagement(doc *model.Document, file, root string, pom pomDocument, properties pomProperties, managed map[string]pomManagedEntry, localValid bool) {
	file, err := filepath.Abs(file)
	nextKnown := err == nil && localValid && len(pom.Profiles) == 0
	add := func(entries map[string]pomManagedEntry) {
		for key, entry := range entries {
			if _, exists := managed[key]; !exists {
				managed[key] = entry
			}
		}
	}
	if pom.Parent.GroupID != "" || pom.Parent.ArtifactID != "" || pom.Parent.Version != "" {
		parent := pomCoordinate{strings.TrimSpace(pom.Parent.GroupID), strings.TrimSpace(pom.Parent.ArtifactID), strings.TrimSpace(pom.Parent.Version)}
		relative := "../pom.xml"
		if pom.Parent.RelativePath != nil {
			relative = strings.TrimSpace(*pom.Parent.RelativePath)
		}
		parentFile := filepath.Join(filepath.Dir(file), filepath.FromSlash(relative))
		if nextKnown && relative != "" && !filepath.IsAbs(relative) && !strings.ContainsAny(relative, "\\$\x00\r\n") {
			entries, ok := readLocalModelManagement(doc, root, parentFile, parent)
			nextKnown = ok
			if ok {
				add(entries)
			}
		} else {
			nextKnown = false
		}
	}

	repo := localBOMRepository(file, pom)
	count := 0
	for _, dep := range pom.Management {
		if strings.TrimSpace(dep.Scope) != "import" {
			continue
		}
		group, _ := expandPOMValue(strings.TrimSpace(dep.GroupID), properties)
		artifact, _ := expandPOMValue(strings.TrimSpace(dep.ArtifactID), properties)
		version, _ := expandPOMValue(strings.TrimSpace(dep.Version), properties)
		id := pomCoordinate{group, artifact, version}
		count++
		if nextKnown && repo != "" && count <= maxLocalBOMs && strings.TrimSpace(dep.Type) == "pom" &&
			strings.TrimSpace(dep.Classifier) == "" && id.literal() && !strings.HasSuffix(id.version, "-SNAPSHOT") {
			bom := filepath.Join(repo, strings.ReplaceAll(id.group, ".", string(filepath.Separator)), id.artifact, id.version, id.artifact+"-"+id.version+".pom")
			if entries, ok := readLocalModelManagement(doc, root, bom, id); ok {
				add(entries)
				continue
			}
		}
		// Earlier unknown imports may define any key, so later ones
		// cannot supply a proven default.
		nextKnown = false
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: id.group + ":" + id.artifact, Scope: "imported_bom"})
	}
}

func localBOMRepository(file string, pom pomDocument) string {
	if len(pom.Repositories) != 1 {
		return ""
	}
	repo := pom.Repositories[0]
	if enabled := strings.TrimSpace(repo.ReleasesEnabled); enabled != "" && enabled != "true" {
		return ""
	}
	basedir := (&url.URL{Path: filepath.ToSlash(filepath.Dir(file))}).EscapedPath()
	raw := strings.NewReplacer("${project.basedir}", basedir, "${basedir}", basedir).Replace(strings.TrimSpace(repo.URL))
	locator, err := url.Parse(raw)
	if err != nil || locator.Scheme != "file" || locator.Opaque != "" || locator.User != nil ||
		(locator.Host != "" && locator.Host != "localhost") || locator.RawQuery != "" || locator.ForceQuery || locator.Fragment != "" ||
		!filepath.IsAbs(filepath.FromSlash(locator.Path)) || strings.ContainsAny(locator.Path, "$\\\x00\r\n") {
		return ""
	}
	return filepath.Clean(filepath.FromSlash(locator.Path))
}

func readLocalModelManagement(doc *model.Document, root, file string, want pomCoordinate) (map[string]pomManagedEntry, bool) {
	if !want.literal() || !localMavenModule(root, file) {
		return nil, false
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	doc.Sources = append(doc.Sources, file)
	pom, data, err := readPOM(file)
	if err != nil {
		return nil, false
	}
	got := pomCoordinate{strings.TrimSpace(pom.GroupID), strings.TrimSpace(pom.ArtifactID), strings.TrimSpace(pom.Version)}
	if got != want || strings.TrimSpace(pom.Packaging) != "pom" || len(pom.Profiles) != 0 ||
		pom.Parent.GroupID != "" || pom.Parent.ArtifactID != "" || pom.Parent.Version != "" {
		return nil, false
	}
	for _, dep := range pom.Management {
		scope := strings.TrimSpace(dep.Scope)
		if scope == "import" || strings.ContainsAny(dep.Version+scope, "${}") {
			return nil, false
		}
	}
	entries, issues := localPOMManagement(pom.Management, nil, common.NewEvidenceSource(file, "maven-pom", data))
	return entries, len(issues) == 0
}
