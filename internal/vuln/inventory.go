package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/enrich"
	"github.com/Pirikara/Ravel/internal/model"
	packageurl "github.com/package-url/packageurl-go"
)

type coordinate struct{ Ecosystem, Name string }

type occurrence struct {
	model.Component
	Key           coordinate
	Repositories  map[string]bool // true when explicitly declared or obtained from matched registry metadata
	Commit        string
	IdentityIssue string
}

var pySeparators = regexp.MustCompile("[-_.]+")
var repoPart = regexp.MustCompile("^[A-Za-z0-9_.-]+$")

func repoName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Host, "github.com") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	switch u.Scheme {
	case "https", "http", "ssh", "git":
	default:
		return ""
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/"), "/")
	if len(parts) != 2 {
		return ""
	}
	parts[1] = strings.TrimSuffix(parts[1], ".git")
	for _, v := range parts {
		if !repoPart.MatchString(v) || v == "." || v == ".." {
			return ""
		}
	}
	return strings.ToLower(strings.Join(parts, "/"))
}

func componentKey(c model.Component) coordinate {
	name := c.Name
	if runtimeRepository(c) != "" {
		return coordinate{"binary", c.Name}
	}
	k := coordinateFromPURL(c.PURL)
	if k.Ecosystem == "github" && slices.ContainsFunc(c.Evidence, func(e model.Evidence) bool { return e.Collector == "github-actions-workflow" }) {
		p, err := packageurl.FromString(c.PURL)
		if err == nil && p.Subpath != "" {
			k.Name += "/" + p.Subpath
		}
		return normalized("githubactions", k.Name)
	}
	if k.Name != "" && k.Ecosystem != "generic" {
		return k
	}
	for _, ev := range c.Evidence {
		switch ev.Collector {
		case "wordpress-plugin-header":
			for _, part := range strings.Split(c.Context, ";") {
				if slug, ok := strings.CutPrefix(part, "slug="); ok && strings.Contains(c.Context, "kind=plugins;") {
					return coordinate{"wordpress-plugin", slug}
				}
			}
		case "deno-lock":
			if ev.Pointer == "/jsr" {
				return normalized("jsr", name)
			}
		case "julia-manifest":
			return normalized("julia", name)
		case "shards-lock":
			return normalized("shards", name)
		case "cabal-freeze":
			return normalized("hackage", name)
		case "bundler-lock", "ruby-installed", "ruby-gemspec", "gem-archive":
			return normalized("gem", name)
		case "go-buildinfo", "go-manifest", "go-vendor":
			return normalized("golang", name)
		case "npm-manifest", "npm-archive", "node-package-json", "npm-lock", "npm-lock-v1", "bun-lock", "pnpm-lock", "yarn-classic", "yarn-berry":
			if alias, ok := strings.CutPrefix(c.Context, "alias-of:"); ok {
				name = alias
			}
			return normalized("npm", name)
		case "python-project", "python-dist-info", "python-egg-info", "python-wheel", "python-egg", "python-installed", "uv-lock", "pylock", "pip-requirements", "pdm-lock", "pipenv-lock", "poetry-lock", "python-pyproject":
			return normalized("pypi", name)
		}
	}
	return k
}

func identityIssue(c model.Component, origins []model.Origin) string {
	k := componentKey(c)
	for _, ev := range c.Evidence {
		if ev.Method == "installed-file-ownership" {
			return "distribution-owned package requires distro advisory assessment"
		}
	}
	if len(c.Patches) > 0 {
		return "locally patched package"
	}
	if p, e := packageurl.FromString(c.PURL); e == nil {
		if p.Type == "generic" && k.Ecosystem != "binary" {
			return "ambiguous package identity"
		}
		for _, q := range p.Qualifiers {
			switch q.Key {
			case "vcs_url", "download_url", "repository_url":
				if q.Key == "vcs_url" && (k.Ecosystem == "swift" || k.Ecosystem == "githubactions") && sameSourceRepository(k, q.Value) {
					continue
				}
				return "source-qualified package"
			}
		}
	}
	for _, o := range origins {
		switch o.Kind {
		case "local":
			// A locally inspected archive identifies the evidence file, not a path dependency.
			if (o.Evidence.Collector == "npm-archive" || o.Evidence.Collector == "python-wheel" || o.Evidence.Collector == "python-egg") && o.Evidence.Method == "artifact-inspection" {
				continue
			}
			return "local package origin"
		case "module_replacement":
			return "replaced Go module"
		case "vcs":
			if (k.Ecosystem == "swift" || k.Ecosystem == "githubactions") && sameSourceRepository(k, o.SafeURL) {
				continue
			}
			return "VCS or local distribution"
		case "declared_registry", "registry_identity", "download_url":
			u, e := url.Parse(o.SafeURL)
			if e != nil || u.Scheme != "https" {
				return "unverified distribution"
			}
			if !publicRegistry(k.Ecosystem, u) {
				return "non-default distribution"
			}
		}
	}
	return ""
}

func inventory(doc model.Document, development []model.Development) ([]occurrence, error) {
	repos := map[string]map[string]bool{}
	confirmed := map[string]string{}
	for _, d := range development {
		repo := repoName(d.SafeURL)
		if repo == "" {
			continue
		}
		if d.Evidence.Collector == "packagist-version" && d.Evidence.Method == "registry-release-commit" && d.Status == "registry_metadata" {
			confirmed[d.Occurrence] = repo
		}
		if repos[d.Occurrence] == nil {
			repos[d.Occurrence] = map[string]bool{}
		}
		repos[d.Occurrence][repo] = repos[d.Occurrence][repo] || d.Status == "declared" || d.Status == "registry_metadata" || d.Status == "recorded_in_install_metadata"
	}
	origins := map[string][]model.Origin{}
	for _, o := range doc.Origins {
		origins[o.Occurrence] = append(origins[o.Occurrence], o)
	}
	var out []occurrence
	seen := map[string]bool{}
	for _, c := range doc.Components {
		if c.ID == "" || seen[c.ID] {
			return nil, fmt.Errorf("empty or duplicate component ID %q", c.ID)
		}
		seen[c.ID] = true
		if c.Kind != "package" && c.Kind != "module" && c.Kind != "sdk" && !(c.Kind == "application" && supported(componentKey(c))) {
			continue
		}
		k := componentKey(c)
		source := runtimeRepository(c)
		if source == "" {
			source = coordinateRepo(k)
		}
		repo := repos[c.ID]
		if source != "" {
			if repo == nil {
				repo = map[string]bool{}
			}
			repo[source] = true
		}
		// A command release is independent of the version of its main module.
		// Keep the SBOM intact, but leave the module version unknown for matching.
		if k.Ecosystem == "golang" && c.Kind == "application" && slices.ContainsFunc(c.Evidence, func(ev model.Evidence) bool {
			return ev.Method == "embedded-command-version"
		}) {
			c.Version = ""
		}
		occ := occurrence{Component: c, Key: k, Repositories: repo, IdentityIssue: identityIssue(c, origins[c.ID])}
		if len(c.Patches) == 0 && len(repo) == 1 {
			for _, o := range origins[c.ID] {
				if o.Kind == "local" || o.Kind == "module_replacement" {
					occ.Commit = ""
					break
				}
				if o.Kind != "vcs" {
					continue
				}
				if !repo[repoName(o.SafeURL)] || !fullGitCommit.MatchString(o.Revision) || occ.Commit != "" && occ.Commit != o.Revision {
					occ.Commit = ""
					break
				}
				occ.Commit = o.Revision
			}
		}
		if occ.Commit != "" && k.Ecosystem == "composer" && confirmed[c.ID] != "" && repo[confirmed[c.ID]] && composerOriginsAgree(origins[c.ID], confirmed[c.ID], occ.Commit) {
			occ.IdentityIssue = ""
		}
		out = append(out, occ)
	}
	if root := doc.Root; root != nil && !seen["root"] {
		c := model.Component{ID: "root", Kind: "application", Name: root.Name, Version: root.Version, Evidence: []model.Evidence{root.Evidence}}
		if k := componentKey(c); supported(k) {
			out = append(out, occurrence{Component: c, Key: k, Repositories: repos["root"], IdentityIssue: "locally declared application"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Enrich just the missing occurrences. Existing source declarations stay attached
// to their own component; a project repository cannot identify its dependencies.
func enrichMissing(ctx context.Context, doc model.Document) ([]model.Development, []model.Issue, error) {
	known := map[string]bool{}
	for _, d := range doc.Development {
		known[d.Occurrence] = true
	}
	sub := model.Document{SchemaVersion: doc.SchemaVersion, Coverage: model.Coverage{Manager: doc.Coverage.Manager}, Origins: slices.Clone(doc.Origins)}
	for _, c := range doc.Components {
		k := componentKey(c)
		if !known[c.ID] && (legacyEcosystem(k) || k.Ecosystem == "gem") {
			sub.Components = append(sub.Components, c)
		}
	}

	sub, e := enrich.NPM(ctx, sub, enrich.Options{RegistryURL: "https://registry.npmjs.org", MaxRequests: 1000})
	if e != nil {
		return nil, nil, e
	}
	sub, e = enrich.PyPI(ctx, sub, enrich.Options{RegistryURL: "https://pypi.org", MaxRequests: 1000})
	if e != nil {
		return nil, nil, e
	}
	sub, e = enrich.RubyGems(ctx, sub, enrich.Options{RegistryURL: "https://rubygems.org", MaxRequests: 1000})
	if e != nil {
		return nil, nil, e
	}
	all, issues, err := enrichVersionProjects(ctx, doc, append(slices.Clone(doc.Development), sub.Development...), false)
	return all, append(sub.Coverage.Issues, issues...), err
}

func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func inventoryDigest(doc model.Document) (string, error) {
	doc.Metadata = nil // Generation timestamps do not change the package inventory.
	b, e := json.Marshal(doc)
	if e != nil {
		return "", e
	}
	return digest(b), nil
}

func composerOriginsAgree(origins []model.Origin, repo, commit string) bool {
	for _, o := range origins {
		switch o.Kind {
		case "vcs":
			if repoName(o.SafeURL) != repo || !strings.EqualFold(o.Revision, commit) {
				return false
			}
		case "download_url":
			u, err := url.Parse(o.SafeURL)
			if err != nil || u.Scheme != "https" || u.Host != "api.github.com" || u.User != nil || !strings.EqualFold(u.Path, "/repos/"+repo+"/zipball/"+commit) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
