package upstream

import (
	"context"
	"crypto/md5" // CocoaPods uses the leading MD5 nibbles to shard its public Specs index.
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"deps.dev/util/semver"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/rdescription"
	"github.com/Pirikara/Ravel/internal/safeurl"
	packageurl "github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"
)

var projectSystems = map[string]string{"npm": "NPM", "pypi": "PYPI", "golang": "GO", "cargo": "CARGO", "nuget": "NUGET", "maven": "MAVEN", "gem": "RUBYGEMS"}
var registryNamePart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

type Release struct {
	GitHubOnly bool
	Key        Coordinate
	PURL       string
	// Only a checkout confirmed against a published Composer release can use this path.
	Commit       string
	Repositories map[string]bool
}

// Endpoint takes an already validated release and returns the provider's version spelling.
func Endpoint(key Coordinate, v string) (string, string) {
	name := key.Name
	switch key.Ecosystem {
	case "hackage", "cran", "julia", "cocoapods":
		if !registryNamePart.MatchString(name) {
			return "", ""
		}
		switch key.Ecosystem {
		case "hackage":
			return "https://hackage.haskell.org/package/" + name + "-" + url.PathEscape(v) + "/" + name + ".cabal", v
		case "cran":
			if !cranVersion.MatchString(v) {
				return "", ""
			}
			return "https://cran.r-project.org/web/packages/" + name + "/DESCRIPTION", v
		case "julia":
			return "https://raw.githubusercontent.com/JuliaRegistries/General/master/" + strings.ToUpper(name[:1]) + "/" + name + "/Package.toml", v
		case "cocoapods":
			sh := fmt.Sprintf("%x", md5.Sum([]byte(name)))
			return "https://raw.githubusercontent.com/CocoaPods/Specs/master/Specs/" + sh[:1] + "/" + sh[1:2] + "/" + sh[2:3] + "/" + name + "/" + url.PathEscape(v) + "/" + name + ".podspec.json", v
		}
	case "pub", "hex":
		if !registryNamePart.MatchString(name) {
			return "", ""
		}
		if key.Ecosystem == "pub" {
			return "https://pub.dev/api/packages/" + name + "/versions/" + url.PathEscape(v), v
		}
		return "https://hex.pm/api/packages/" + name, v
	case "composer":
		vendor, pkg, ok := strings.Cut(name, "/")
		if !ok || !registryNamePart.MatchString(vendor) || !registryNamePart.MatchString(pkg) {
			return "", ""
		}
		return "https://packagist.org/packages/" + name + ".json", v
	}
	sys := projectSystems[key.Ecosystem]
	if sys == "" {
		return "", ""
	}
	if sys == "GO" {
		v = "v" + v
	}
	return "https://api.deps.dev/v3/systems/" + sys + "/packages/" + url.PathEscape(name) + "/versions/" + url.PathEscape(v), v
}

func getProjectMetadata(ctx context.Context, client *http.Client, endpoint string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("version metadata: %s", res.Status)
	}
	return readBounded(res.Body, limit)
}

// Projects returns repository associations without claiming artifact provenance.
func Projects(ctx context.Context, client *http.Client, c Release, endpoint, v string) ([]model.Development, error) {
	key := c.Key
	var body []byte
	var fields map[string]rdescription.Field
	var err error
	if key.Ecosystem == "cran" {
		body, fields, endpoint, err = cranReleaseDescription(ctx, client, endpoint, key.Name, v)
	} else {
		body, err = getProjectMetadata(ctx, client, endpoint, 8<<20)
	}
	if err != nil || body == nil {
		return nil, err
	}
	evidence := model.Evidence{Collector: "version-upstream", InputPath: endpoint, InputDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(body)), Method: "source-repository-association", ObservedAt: time.Now().UTC().Format(time.RFC3339)}
	var out []model.Development
	add := func(raw, pointer string) {
		repo, directory := repositoryURL(raw, c.GitHubOnly)
		if repo != "" {
			ev := evidence
			ev.Pointer = pointer
			out = append(out, model.Development{SafeURL: repo, Directory: directory, Status: "registry_metadata", Evidence: ev})
		}
	}
	switch key.Ecosystem {
	case "cocoapods":
		var m struct {
			Name, Version string
			Source        struct{ Git string }
		}
		if err = json.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		if m.Name == key.Name && m.Version == v {
			add(m.Source.Git, "/source/git")
		}
		return out, nil
	case "julia":
		var m struct{ Name, UUID, Repo string }
		if err = toml.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		p, err := packageurl.FromString(c.PURL)
		if err == nil && m.Name == key.Name && m.UUID != "" && strings.EqualFold(p.Qualifiers.Map()["uuid"], m.UUID) {
			add(m.Repo, "/repo")
		}
		return out, nil
	case "cran":
		if fields["URL"].Repeated {
			return nil, fmt.Errorf("ambiguous URL fields in R DESCRIPTION")
		}
		evidence.Line = fields["URL"].Line
		for _, raw := range strings.FieldsFunc(fields["URL"].Value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			add(raw, "URL")
		}
		return out, nil
	case "hackage":
		name, version, repo := "", "", ""
		head := false
		for _, line := range strings.Split(string(body), "\n") {
			text := strings.TrimSpace(line)
			if text == "" || strings.HasPrefix(text, "--") {
				continue
			}
			nested := line[0] == ' ' || line[0] == '\t'
			if !nested {
				head = strings.EqualFold(text, "source-repository head")
			}
			field, value, _ := strings.Cut(text, ":")
			value = strings.TrimSpace(value)
			switch {
			case !nested && strings.EqualFold(field, "name"):
				name = value
			case !nested && strings.EqualFold(field, "version"):
				version = value
			case head && nested && strings.EqualFold(field, "location"):
				repo = value
			}
		}
		if name == key.Name && version == v {
			add(repo, "source-repository head/location")
		}
		return out, nil
	case "pub":
		var m struct {
			Version string
			Pubspec struct{ Name, Version, Repository string }
		}
		if err = json.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		if m.Pubspec.Name == key.Name && m.Version == v && m.Pubspec.Version == v {
			add(m.Pubspec.Repository, "/pubspec/repository")
		}
		return out, nil
	case "hex":
		var m struct {
			Name     string
			Meta     struct{ Links map[string]string }
			Releases []struct{ Version string }
		}
		if err = json.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		if m.Name == key.Name && slices.ContainsFunc(m.Releases, func(r struct{ Version string }) bool { return r.Version == v }) {
			for _, label := range []string{"GitHub", "Github", "Repository", "Source"} {
				add(m.Meta.Links[label], "/meta/links/"+label)
			}
		}
		return out, nil
	case "composer":
		var m struct {
			Package struct {
				Name     string
				Versions map[string]struct {
					Name, Version string
					Source        struct{ URL, Reference string }
				}
			}
		}
		if err = json.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		if m.Package.Name != key.Name {
			return nil, nil
		}
		for _, label := range []string{v, "v" + v} {
			release, ok := m.Package.Versions[label]
			if !ok || release.Name != key.Name || strings.TrimPrefix(release.Version, "v") != v {
				continue
			}
			if c.Commit != "" && (!strings.EqualFold(c.Commit, release.Source.Reference) || !c.Repositories[GitHub(release.Source.URL)]) {
				continue
			}
			add(release.Source.URL, "/package/versions/"+label+"/source/url")
			if c.Commit != "" && len(out) > 0 {
				out[0].Evidence.Method = "registry-release-commit"
				out[0].Evidence.Collector = "packagist-version"
			}
			return out, nil
		}
		return nil, nil
	}
	var metadata struct {
		VersionKey      struct{ System, Name, Version string }
		Links           []struct{ Label, URL string }
		RelatedProjects []struct {
			ProjectKey                       struct{ ID string }
			RelationType, RelationProvenance string
		}
	}
	if err = json.Unmarshal(body, &metadata); err != nil {
		return nil, err
	}
	release := metadata.VersionKey
	if release.System != projectSystems[key.Ecosystem] || Normalize(key.Ecosystem, release.Name) != key || !SameRelease(key.Ecosystem, v, release.Version) {
		return nil, nil
	}
	for i, rel := range metadata.RelatedProjects {
		if rel.RelationType != "SOURCE_REPO" {
			continue
		}
		add("https://"+rel.ProjectKey.ID, fmt.Sprintf("/relatedProjects/%d", i))
	}
	if !c.GitHubOnly && len(out) == 0 {
		for i, link := range metadata.Links {
			if link.Label == "SOURCE_REPO" {
				add(link.URL, fmt.Sprintf("/links/%d/url", i))
			}
		}
	}
	return out, nil
}

// SameRelease accounts for zero padding in PyPI metadata (e.g. 3.10 and 3.10.0).
// Preserve the spelling in the inventory and reject local builds and ranges.
func SameRelease(ecosystem, requested, reported string) bool {
	if ecosystem != "pypi" {
		return requested == reported
	}
	if requested == "" || reported == "" || strings.Contains(requested, "+") || strings.Contains(reported, "+") {
		return false
	}
	a, err := semver.PyPI.Parse(requested)
	if err != nil || a.IsWildcard() {
		return false
	}
	b, err := semver.PyPI.Parse(reported)
	return err == nil && !b.IsWildcard() && a.Compare(b) == 0
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("response exceeds size limit")
	}
	return b, e
}

// Only accept repository-shaped links. A GitHub tree can identify a package
// within a monorepo. Do not interpret issue trackers or arbitrary websites as code.
func repositoryURL(raw string, githubOnly bool) (string, string) {
	if githubOnly {
		if repo := GitHub(raw); repo != "" {
			return "https://github.com/" + repo, ""
		}
		return "", ""
	}
	u, err := url.Parse(safeurl.Clean(raw))
	if err != nil || u.Host == "" {
		return "", ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for _, part := range parts {
		if !repoPart.MatchString(part) || part == "." || part == ".." {
			return "", ""
		}
	}
	switch strings.ToLower(u.Host) {
	case "github.com":
		dir := ""
		if len(parts) >= 5 && parts[2] == "tree" && (parts[3] == "main" || parts[3] == "master") {
			dir = strings.Join(parts[4:], "/")
			u.Path = "/" + strings.Join(parts[:2], "/")
			u.RawPath = ""
		}
		if repo := GitHub(u.String()); repo != "" {
			return "https://github.com/" + repo, dir
		}
	case "gitlab.com", "codeberg.org", "bitbucket.org":
		if len(parts) == 2 {
			return u.String(), ""
		}
	case "go.googlesource.com":
		if len(parts) == 1 {
			return u.String(), ""
		}
	}
	return "", ""
}
