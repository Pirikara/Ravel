// Package upstream identifies public package sources from recorded evidence
// and release metadata. It does not resolve dependency graphs.
package upstream

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
	packageurl "github.com/package-url/packageurl-go"
)

type Coordinate struct{ Ecosystem, Name string }

var pySeparators = regexp.MustCompile("[-_.]+")
var repoPart = regexp.MustCompile("^[A-Za-z0-9_.-]+$")

func GitHub(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Host, "github.com") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	switch u.Scheme {
	case "https", "http", "ssh", "git":
	default:
		return ""
	}
	parts := strings.Split(strings.TrimRight(strings.TrimPrefix(u.Path, "/"), "/"), "/")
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

func ComponentKey(c model.Component) Coordinate {
	name := c.Name
	k := FromPURL(c.PURL)
	if k.Ecosystem == "github" && slices.ContainsFunc(c.Evidence, func(e model.Evidence) bool { return e.Collector == "github-actions-workflow" }) {
		p, err := packageurl.FromString(c.PURL)
		if err == nil && p.Subpath != "" {
			k.Name += "/" + p.Subpath
		}
		return Normalize("githubactions", k.Name)
	}
	if k.Name != "" && k.Ecosystem != "generic" {
		return k
	}
	for _, ev := range c.Evidence {
		switch ev.Collector {
		case "wordpress-plugin-header":
			for _, part := range strings.Split(c.Context, ";") {
				if slug, ok := strings.CutPrefix(part, "slug="); ok && strings.Contains(c.Context, "kind=plugins;") {
					return Coordinate{"wordpress-plugin", slug}
				}
			}
		case "deno-lock":
			if ev.Pointer == "/jsr" {
				return Normalize("jsr", name)
			}
		case "julia-manifest":
			return Normalize("julia", name)
		case "shards-lock":
			return Normalize("shards", name)
		case "cabal-freeze":
			return Normalize("hackage", name)
		case "bundler-lock", "ruby-installed", "ruby-gemspec", "gem-archive":
			return Normalize("gem", name)
		case "go-buildinfo", "go-manifest", "go-vendor":
			return Normalize("golang", name)
		case "npm-manifest", "npm-archive", "node-package-json", "npm-lock", "npm-lock-v1", "bun-lock", "pnpm-lock", "yarn-classic", "yarn-berry":
			if alias, ok := strings.CutPrefix(c.Context, "alias-of:"); ok {
				name = alias
			}
			return Normalize("npm", name)
		case "python-project", "python-dist-info", "python-egg-info", "python-wheel", "python-egg", "python-installed", "uv-lock", "pylock", "pip-requirements", "pdm-lock", "pipenv-lock", "poetry-lock", "python-pyproject":
			return Normalize("pypi", name)
		}
	}
	return k
}

func IdentityIssue(k Coordinate, c model.Component, origins []model.Origin) string {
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

func Normalize(eco, name string) Coordinate {
	eco = strings.ToLower(eco)
	switch eco {
	case "pip", "pypi":
		return Coordinate{"pypi", pySeparators.ReplaceAllString(strings.ToLower(name), "-")}
	case "go", "golang":
		eco = "golang"
	case "rust", "crates.io", "cargo":
		eco = "cargo"
	case "rubygems", "gem":
		eco = "gem"
	case "packagist", "composer":
		eco = "composer"
		name = strings.ToLower(name)
	case "nuget":
		eco = "nuget"
		name = strings.ToLower(name)
	case "erlang", "hex":
		eco = "hex"
	case "actions", "github actions", "githubactions":
		eco = "githubactions"
		name = strings.ToLower(name)
	case "swifturl", "swift":
		eco = "swift"
		name = strings.TrimRight(strings.TrimPrefix(name, "https://"), "/")
		name = strings.TrimSuffix(name, ".git")
	}
	return Coordinate{eco, name}
}

func FromPURL(raw string) Coordinate {
	// packageurl-go lowercases Go module paths, which are case sensitive.
	typ := ""
	if strings.HasPrefix(raw, "pkg:golang/") {
		typ = "golang"
		raw = "pkg:generic/" + strings.TrimPrefix(raw, "pkg:golang/")
	}
	p, err := packageurl.FromString(raw)
	if err != nil {
		return Coordinate{}
	}
	if typ == "" {
		typ = p.Type
	}
	name := p.Name
	if p.Namespace != "" {
		sep := "/"
		if typ == "maven" {
			sep = ":"
		}
		name = p.Namespace + sep + name
	}
	return Normalize(typ, name)
}

func CoordinateRepo(k Coordinate) string {
	if k == (Coordinate{"golang", "stdlib"}) {
		return "golang/go"
	}
	switch k.Ecosystem {
	case "githubactions":
		parts := strings.Split(k.Name, "/")
		if len(parts) < 2 {
			return ""
		}
		return GitHub("https://github.com/" + strings.Join(parts[:2], "/"))
	case "swift", "golang":
		if !strings.HasPrefix(strings.ToLower(k.Name), "github.com/") {
			return ""
		}
		parts := strings.Split(k.Name, "/")
		if len(parts) < 3 {
			return ""
		}
		return GitHub("https://" + strings.Join(parts[:3], "/"))
	}
	return ""
}

func sameSourceRepository(k Coordinate, raw string) bool {
	repo := CoordinateRepo(k)
	if repo == "" {
		return false
	}
	raw = strings.TrimPrefix(raw, "git+")
	raw, _, _ = strings.Cut(raw, "@")
	return GitHub(raw) == repo
}

func publicRegistry(eco string, u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	switch eco {
	case "npm":
		return u.Host == "registry.npmjs.org"
	case "pypi":
		return u.Host == "pypi.org" || u.Host == "files.pythonhosted.org"
	case "cargo":
		return u.Host == "crates.io" || u.Host == "index.crates.io" || u.Host == "static.crates.io" || u.Host == "github.com" && strings.TrimSuffix(u.Path, "/") == "/rust-lang/crates.io-index"
	case "gem":
		return u.Host == "rubygems.org" || u.Host == "index.rubygems.org"
	case "nuget":
		return u.Host == "api.nuget.org" || u.Host == "www.nuget.org" || u.Host == "globalcdn.nuget.org"
	case "golang":
		return u.Host == "proxy.golang.org"
	case "maven":
		return (u.Host == "repo.maven.apache.org" || u.Host == "repo1.maven.org") && (u.Path == "/maven2" || strings.HasPrefix(u.Path, "/maven2/"))
	case "composer":
		return u.Host == "packagist.org" || u.Host == "repo.packagist.org"
	case "pub":
		return u.Host == "pub.dev" || u.Host == "pub.dartlang.org"
	case "hex":
		return u.Host == "hex.pm" || u.Host == "repo.hex.pm"
	case "hackage":
		return u.Host == "hackage.haskell.org"
	case "cran":
		return u.Host == "cran.r-project.org" || u.Host == "cloud.r-project.org"
	case "jsr":
		return u.Host == "jsr.io"
	case "cocoapods":
		return u.Host == "cdn.cocoapods.org"
	case "conan":
		return u.Host == "center.conan.io" || u.Host == "center2.conan.io"
	case "julia":
		return u.Host == "github.com" && strings.TrimSuffix(u.Path, "/") == "/JuliaRegistries/General"
	}
	return false
}

// PublicPackage permits an explicit public registry qualifier when the
// recorded registry agrees. It never changes the identity in the SBOM.
func PublicPackage(k Coordinate, c model.Component, origins []model.Origin) bool {
	if c.PURLBasis == "source_ambiguous" {
		return false
	}
	if c.PURL != "" {
		p, err := packageurl.FromString(c.PURL)
		if err != nil || p.Type == "generic" || p.Version != "" && !SameRelease(k.Ecosystem, c.Version, p.Version) {
			return false
		}
		q := p.Qualifiers.Map()
		if raw := q["repository_url"]; raw != "" {
			u, err := url.Parse(raw)
			if err != nil || !publicRegistry(k.Ecosystem, u) || !slices.ContainsFunc(origins, func(o model.Origin) bool {
				return (o.Kind == "declared_registry" || o.Kind == "registry_identity") && strings.TrimSuffix(o.SafeURL, "/") == strings.TrimSuffix(raw, "/")
			}) {
				return false
			}
			delete(q, "repository_url")
			p.Qualifiers = packageurl.QualifiersFromMap(q)
			c.PURL = p.ToString()
		}
	}
	return IdentityIssue(k, c, origins) == ""
}

// RecordedRegistry requires positive evidence for this occurrence. An
// ecosystem, a bare PURL or a configured list of feeds is insufficient.
func RecordedRegistry(k Coordinate, origins []model.Origin) bool {
	for _, o := range origins {
		switch o.Kind {
		case "declared_registry", "registry_identity", "download_url":
		default:
			continue
		}
		switch o.Status {
		case "declared", "recorded_in_install_metadata", "confirmed", "correlated_from_lockfile":
		default:
			continue
		}
		u, err := url.Parse(o.SafeURL)
		if err == nil && publicRegistry(k.Ecosystem, u) {
			return true
		}
	}
	return false
}
