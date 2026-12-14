package vuln

import (
	"context"
	"crypto/md5" // CocoaPods uses the leading MD5 nibbles to shard its public Specs index.
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/rdescription"
	packageurl "github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"
)

var projectSystems = map[string]string{"npm": "NPM", "pypi": "PYPI", "golang": "GO", "cargo": "CARGO", "nuget": "NUGET", "maven": "MAVEN", "gem": "RUBYGEMS"}
var registryNamePart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// A failed lookup cannot retire a previously observed repository for the same
// inventory occurrence. A successful lookup that omits or replaces it can.
func restoreUpstreams(path string, s *Snapshot) []model.Development {
	type lookup struct{ id, issue string }
	failed := map[lookup]bool{}
	for _, issue := range s.EnrichmentIssues {
		if issue.Code == "registry_metadata_unavailable" || issue.Code == "upstream_metadata_unavailable" {
			failed[lookup{issue.Scope, issue.Code}] = true
		}
	}
	if len(failed) == 0 {
		return nil
	}
	for _, d := range s.Development {
		if d.Status == "registry_metadata" && repoName(d.SafeURL) != "" {
			delete(failed, lookup{d.Occurrence, "registry_metadata_unavailable"})
			delete(failed, lookup{d.Occurrence, "upstream_metadata_unavailable"})
		}
	}
	for k := range failed {
		s.RefreshFailures["upstream:"+k.id] = ""
	}
	var previous, restored []model.Development
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &previous) != nil {
		return nil
	}
	for _, d := range previous {
		if d.Status != "registry_metadata" || repoName(d.SafeURL) == "" {
			continue
		}
		issue := "registry_metadata_unavailable"
		if d.Evidence.Collector == "version-upstream" || d.Evidence.Collector == "packagist-version" {
			issue = "upstream_metadata_unavailable"
		}
		if failed[lookup{d.Occurrence, issue}] {
			restored = append(restored, d)
			key := "upstream:" + d.Occurrence
			s.RefreshFailures[key] = max(s.RefreshFailures[key], d.Evidence.ObservedAt)
		}
	}
	return restored
}

func projectEndpoint(c occurrence) (string, string) {
	v, ok := releaseVersion(c.Key, c.Version)
	if !ok {
		return "", ""
	}
	name := c.Key.Name
	switch c.Key.Ecosystem {
	case "hackage", "cran", "julia", "cocoapods":
		if !registryNamePart.MatchString(name) {
			return "", ""
		}
		switch c.Key.Ecosystem {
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
		if c.Key.Ecosystem == "pub" {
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
	sys := projectSystems[c.Key.Ecosystem]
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

// Registry metadata supplies project associations only. Advisory records
// still come directly from the repository that published them.
func versionProjects(ctx context.Context, client *http.Client, c occurrence, endpoint, v string) ([]model.Development, error) {
	var body []byte
	var fields map[string]rdescription.Field
	var err error
	if c.Key.Ecosystem == "cran" {
		body, fields, endpoint, err = cranReleaseDescription(ctx, client, endpoint, c.Key.Name, v)
	} else {
		body, err = getProjectMetadata(ctx, client, endpoint, 8<<20)
	}
	if err != nil || body == nil {
		return nil, err
	}
	evidence := model.Evidence{Collector: "version-upstream", InputPath: endpoint, InputDigest: digest(body), Method: "source-repository-association", ObservedAt: time.Now().UTC().Format(time.RFC3339)}
	var out []model.Development
	add := func(raw, pointer string) {
		repo := repoName(raw)
		if repo != "" {
			ev := evidence
			ev.Pointer = pointer
			out = append(out, model.Development{SafeURL: "https://github.com/" + repo, Status: "registry_metadata", Evidence: ev})
		}
	}
	switch c.Key.Ecosystem {
	case "cocoapods":
		var m struct {
			Name, Version string
			Source        struct{ Git string }
		}
		if err = json.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		if m.Name == c.Key.Name && m.Version == v {
			add(m.Source.Git, "/source/git")
		}
		return out, nil
	case "julia":
		var m struct{ Name, UUID, Repo string }
		if err = toml.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		p, err := packageurl.FromString(c.PURL)
		if err == nil && m.Name == c.Key.Name && m.UUID != "" && strings.EqualFold(p.Qualifiers.Map()["uuid"], m.UUID) {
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
		if name == c.Key.Name && version == v {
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
		if m.Pubspec.Name == c.Key.Name && m.Version == v && m.Pubspec.Version == v {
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
		if m.Name == c.Key.Name && slices.ContainsFunc(m.Releases, func(r struct{ Version string }) bool { return r.Version == v }) {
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
		if m.Package.Name != c.Key.Name {
			return nil, nil
		}
		for _, label := range []string{v, "v" + v} {
			release, ok := m.Package.Versions[label]
			if !ok || release.Name != c.Key.Name || strings.TrimPrefix(release.Version, "v") != v {
				continue
			}
			if c.Commit != "" && (!strings.EqualFold(c.Commit, release.Source.Reference) || !c.Repositories[repoName(release.Source.URL)]) {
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
		RelatedProjects []struct {
			ProjectKey                       struct{ ID string }
			RelationType, RelationProvenance string
		}
	}
	if err = json.Unmarshal(body, &metadata); err != nil {
		return nil, err
	}
	key := metadata.VersionKey
	if key.System != projectSystems[c.Key.Ecosystem] || normalized(c.Key.Ecosystem, key.Name) != c.Key || key.Version != v {
		return nil, nil
	}
	for i, rel := range metadata.RelatedProjects {
		if rel.RelationType != "SOURCE_REPO" {
			continue
		}
		repo := repoName("https://" + rel.ProjectKey.ID)
		if repo == "" {
			continue
		}
		add("https://github.com/"+repo, fmt.Sprintf("/relatedProjects/%d", i))
	}
	return out, nil
}

func enrichVersionProjects(ctx context.Context, doc model.Document, development []model.Development, composerOnly bool) ([]model.Development, []model.Issue, error) {
	occs, err := inventory(doc, development)
	if err != nil {
		return nil, nil, err
	}
	type lookup struct {
		c        occurrence
		url, v   string
		ids      []string
		projects []model.Development
		err      error
	}
	var jobs []lookup
	indices := map[[5]string]int{}
	var issues []model.Issue
	for _, c := range occs {
		verifyComposer := c.Key.Ecosystem == "composer" && c.Commit != "" && (c.IdentityIssue == "source-qualified package" || c.IdentityIssue == "VCS or local distribution")
		if c.Kind != "package" || !verifyComposer && (composerOnly || c.IdentityIssue != "" || len(c.Repositories) > 0) {
			continue
		}
		endpoint, v := projectEndpoint(c)
		if endpoint == "" {
			continue
		}
		key := [5]string{endpoint, v, c.Commit, "", c.PURL}
		for repo := range c.Repositories {
			key[3] = repo
		}
		i, exists := indices[key]
		if !exists {
			if len(jobs) >= 1000 {
				issues = append(issues, model.Issue{Code: "registry_metadata_request_limit", Name: c.Name})
				continue
			}
			i = len(jobs)
			indices[key] = i
			jobs = append(jobs, lookup{c: c, url: endpoint, v: v})
		}
		jobs[i].ids = append(jobs[i].ids, c.ID)
	}
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	eachIndex(len(jobs), func(i int) { j := &jobs[i]; j.projects, j.err = versionProjects(ctx, client, j.c, j.url, j.v) })
	for _, j := range jobs {
		for _, id := range j.ids {
			if j.err != nil {
				issues = append(issues, model.Issue{Code: "upstream_metadata_unavailable", Name: j.c.Name, Scope: id})
				continue
			}
			for _, d := range j.projects {
				d.Occurrence = id
				development = append(development, d)
			}
		}
	}
	return development, issues, nil
}

func recordedRepositories(doc model.Document) []model.Development {
	out := slices.Clone(doc.Development)
	type link struct{ id, url string }
	seen := map[link]bool{}
	for _, d := range out {
		seen[link{d.Occurrence, repoName(d.SafeURL)}] = true
	}
	for _, o := range doc.Origins {
		repo := repoName(o.SafeURL)
		key := link{o.Occurrence, repo}
		if o.Kind != "vcs" || repo == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, model.Development{Occurrence: o.Occurrence, SafeURL: o.SafeURL, Status: o.Status, Evidence: o.Evidence})
	}
	return out
}
