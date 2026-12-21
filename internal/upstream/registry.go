package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"golang.org/x/mod/module"
)

// RegistryEndpoint selects a fixed package service. Keep the list closed so
// adding a new index to Endpoint cannot implicitly disclose SBOM coordinates.
func RegistryEndpoint(k Coordinate, version string) (string, string) {
	switch k.Ecosystem {
	case "cargo":
		if registryNamePart.MatchString(k.Name) {
			return "https://crates.io/api/v1/crates/" + k.Name + "/" + url.PathEscape(version), version
		}
	case "golang":
		v := "v" + version
		escaped, err := module.EscapePath(k.Name)
		escapedVersion, versionErr := module.EscapeVersion(v)
		if err == nil && versionErr == nil && module.Check(k.Name, v) == nil {
			return "https://proxy.golang.org/" + escaped + "/@v/" + escapedVersion + ".info", v
		}
	case "nuget":
		if registryNamePart.MatchString(k.Name) {
			return "https://api.nuget.org/v3-flatcontainer/" + k.Name + "/" + url.PathEscape(strings.ToLower(version)) + "/" + k.Name + ".nuspec", version
		}
	case "maven":
		group, artifact, ok := strings.Cut(k.Name, ":")
		if ok {
			return pomURL(group, artifact, version), version
		}
	case "composer", "pub", "hex", "cran", "hackage", "cocoapods", "julia":
		return Endpoint(k, version)
	}
	return "", ""
}

// RegistryProjects is for SBOM enrichment only. An absent field, wrong release
// or failed lookup never triggers a query to a secondary index.
func RegistryProjects(ctx context.Context, client *http.Client, c Release, endpoint, version string) ([]model.Development, error) {
	switch c.Key.Ecosystem {
	case "golang", "cargo", "nuget", "maven":
	default:
		return Projects(ctx, client, c, endpoint, version)
	}
	body, err := getProjectMetadata(ctx, client, endpoint, 2<<20)
	if err != nil || body == nil {
		return nil, err
	}
	var raw, pointer string
	method := "source-repository-association"
	switch c.Key.Ecosystem {
	case "golang":
		var info struct {
			Version string
			Origin  struct{ VCS, URL string }
		}
		if err := json.Unmarshal(body, &info); err != nil {
			return nil, err
		}
		if info.Version == version && info.Origin.VCS == "git" {
			raw, pointer = info.Origin.URL, "/Origin/URL"
		}
	case "cargo":
		var data struct {
			Version struct{ Crate, Num, Repository string }
		}
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		if data.Version.Crate == c.Key.Name && data.Version.Num == version {
			raw, pointer = data.Version.Repository, "/version/repository"
		}
	case "nuget":
		var pkg struct {
			XMLName    xml.Name `xml:"package"`
			ID         string   `xml:"metadata>id"`
			Version    string   `xml:"metadata>version"`
			Repository struct {
				URL string `xml:"url,attr"`
			} `xml:"metadata>repository"`
		}
		if err := xml.Unmarshal(body, &pkg); err != nil {
			return nil, err
		}
		if strings.EqualFold(pkg.ID, c.Key.Name) && strings.EqualFold(pkg.Version, version) {
			raw, pointer = pkg.Repository.URL, "/package/metadata/repository/@url"
		}
	case "maven":
		group, artifact, _ := strings.Cut(c.Key.Name, ":")
		seen := map[string]bool{endpoint: true}
		for depth := 0; ; depth++ {
			var pom struct {
				XMLName xml.Name `xml:"project"`
				pomIdentity
				Parent pomIdentity `xml:"parent"`
				SCM    *struct {
					URL        string `xml:"url"`
					Connection string `xml:"connection"`
				} `xml:"scm"`
			}
			if err := xml.Unmarshal(body, &pom); err != nil {
				return nil, err
			}
			if pom.Group == "" {
				pom.Group = pom.Parent.Group
			}
			if pom.Version == "" {
				pom.Version = pom.Parent.Version
			}
			if pom.Group != group || pom.Artifact != artifact || pom.Version != version {
				return nil, nil
			}
			if pom.SCM != nil {
				raw, pointer = pom.SCM.URL, "/project/scm/url"
				if repo, _ := repositoryURL(strings.TrimSpace(raw), false); repo == "" {
					raw, pointer = strings.TrimPrefix(strings.TrimSpace(pom.SCM.Connection), "scm:git:"), "/project/scm/connection"
				}
				break
			}
			// A shared build parent can belong to a different codebase.
			// Only consider same-group, same-release parents in Central.
			if depth >= 2 || pom.Parent.Group != group || pom.Parent.Version != version {
				return nil, nil
			}
			artifact = pom.Parent.Artifact
			endpoint = pomURL(group, artifact, version)
			if endpoint == "" || seen[endpoint] {
				return nil, nil
			}
			seen[endpoint] = true
			body, err = getProjectMetadata(ctx, client, endpoint, 2<<20)
			if err != nil || body == nil {
				return nil, err
			}
			method = "maven-parent-scm"
		}
	}
	repo, dir := repositoryURL(strings.TrimSpace(raw), false)
	if repo == "" {
		return nil, nil
	}
	ev := model.Evidence{Collector: "version-upstream", InputPath: endpoint, InputDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(body)), Pointer: pointer, Method: method, ObservedAt: time.Now().UTC().Format(time.RFC3339)}
	return []model.Development{{SafeURL: repo, Directory: dir, Evidence: ev}}, nil
}

type pomIdentity struct {
	Group    string `xml:"groupId"`
	Artifact string `xml:"artifactId"`
	Version  string `xml:"version"`
}

func pomURL(group, artifact, version string) string {
	if !registryNamePart.MatchString(artifact) || !registryNamePart.MatchString(version) {
		return ""
	}
	for _, segment := range strings.Split(group, ".") {
		if !registryNamePart.MatchString(segment) {
			return ""
		}
	}
	return "https://repo.maven.apache.org/maven2/" + strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + version + "/" + artifact + "-" + version + ".pom"
}
