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
	IdentityIssue string
}

var pySeparators = regexp.MustCompile("[-_.]+")
var repoPart = regexp.MustCompile("^[A-Za-z0-9_.-]+$")

func normalized(eco, name string) coordinate {
	if eco == "pip" {
		eco = "pypi"
	}
	if eco == "pypi" {
		name = pySeparators.ReplaceAllString(strings.ToLower(name), "-")
	}
	return coordinate{eco, name}
}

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
	if p, e := packageurl.FromString(c.PURL); e == nil && p.Type != "generic" {
		name = p.Name
		if p.Namespace != "" {
			name = p.Namespace + "/" + p.Name
		}
		return normalized(p.Type, name)
	}
	for _, ev := range c.Evidence {
		switch ev.Collector {
		case "npm-manifest", "npm-archive", "node-package-json", "npm-lock", "npm-lock-v1", "bun-lock", "pnpm-lock", "yarn-classic", "yarn-berry":
			if alias, ok := strings.CutPrefix(c.Context, "alias-of:"); ok {
				name = alias
			}
			return normalized("npm", name)
		case "python-project", "python-dist-info", "python-egg-info", "python-wheel", "python-installed", "uv-lock", "pylock", "pip-requirements", "pdm-lock", "pipenv-lock", "poetry-lock", "python-pyproject":
			return normalized("pypi", name)
		}
	}
	return coordinate{}
}

func supported(k coordinate) bool {
	return k.Name != "" && (k.Ecosystem == "npm" || k.Ecosystem == "pypi")
}

func identityIssue(c model.Component, origins []model.Origin) string {
	for _, ev := range c.Evidence {
		if ev.Method == "installed-file-ownership" {
			return "distribution-owned package requires distro advisory assessment"
		}
	}
	if len(c.Patches) > 0 {
		return "locally patched package"
	}
	if p, e := packageurl.FromString(c.PURL); e == nil {
		if p.Type == "generic" {
			return "ambiguous package identity"
		}
		for _, q := range p.Qualifiers {
			switch q.Key {
			case "vcs_url", "download_url", "repository_url":
				return "source-qualified package"
			}
		}
	}
	for _, o := range origins {
		switch o.Kind {
		case "local":
			// A locally inspected archive identifies the evidence file, not a path dependency.
			if (o.Evidence.Collector == "npm-archive" || o.Evidence.Collector == "python-wheel") && o.Evidence.Method == "artifact-inspection" {
				continue
			}
			return "local package origin"
		case "vcs":
			return "VCS or local distribution"
		case "declared_registry", "registry_identity", "download_url":
			u, e := url.Parse(o.SafeURL)
			if e != nil || u.Scheme != "https" {
				return "unverified distribution"
			}
			eco := componentKey(c).Ecosystem
			if eco == "npm" && u.Host != "registry.npmjs.org" || eco == "pypi" && u.Host != "pypi.org" && u.Host != "files.pythonhosted.org" {
				return "non-default distribution"
			}
		}
	}
	return ""
}

func inventory(doc model.Document, development []model.Development) ([]occurrence, error) {
	repos := map[string]map[string]bool{}
	for _, d := range development {
		repo := repoName(d.SafeURL)
		if repo == "" {
			continue
		}
		if repos[d.Occurrence] == nil {
			repos[d.Occurrence] = map[string]bool{}
		}
		repos[d.Occurrence][repo] = repos[d.Occurrence][repo] || d.Status == "declared" || d.Status == "registry_metadata"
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
		if c.Kind != "package" && !(c.Kind == "application" && supported(componentKey(c))) {
			continue
		}
		out = append(out, occurrence{c, componentKey(c), repos[c.ID], identityIssue(c, origins[c.ID])})
	}
	if root := doc.Root; root != nil && !seen["root"] {
		c := model.Component{ID: "root", Kind: "application", Name: root.Name, Version: root.Version, Evidence: []model.Evidence{root.Evidence}}
		if k := componentKey(c); supported(k) {
			out = append(out, occurrence{c, k, repos["root"], "locally declared application"})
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
		if !known[c.ID] && supported(componentKey(c)) {
			sub.Components = append(sub.Components, c)
		}
	}
	if len(sub.Components) == 0 {
		return doc.Development, nil, nil
	}
	sub, e := enrich.NPM(ctx, sub, enrich.Options{RegistryURL: "https://registry.npmjs.org", MaxRequests: 1000})
	if e != nil {
		return nil, nil, e
	}
	sub, e = enrich.PyPI(ctx, sub, enrich.Options{RegistryURL: "https://pypi.org", MaxRequests: 1000})
	if e != nil {
		return nil, nil, e
	}
	return append(append([]model.Development{}, doc.Development...), sub.Development...), sub.Coverage.Issues, nil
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
