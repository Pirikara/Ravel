package runtimeversion

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"
)

type addSourced func(name, version, relation, pointer, policy string, info toolInfo) error

type toolInfo struct {
	backend, pointer, integrity string
	generic                     bool
	directURL                   string
	sources                     []model.ToolSource
	registry                    *model.ToolSource
	opaque, invalidRegistry     bool
}

func downloadURL(raw string) string {
	if strings.ContainsAny(raw, "{}$") {
		return ""
	}
	clean := safeurl.Clean(raw)
	if strings.HasPrefix(clean, "https://") || strings.HasPrefix(clean, "http://") {
		return clean
	}
	return ""
}

func (info *toolInfo) download(fields map[string]any, platform, pointer, key, kind string) {
	raw, _ := fields[key].(string)
	if clean := downloadURL(raw); clean != "" {
		info.sources = append(info.sources, model.ToolSource{Kind: kind, Status: "declared", SafeURL: clean, Redacted: raw != clean, Platform: platform, Pointer: pointer + "." + key})
	} else if raw != "" && kind == "download_url" {
		info.opaque = true
	}
}

func (info *toolInfo) platform(fields map[string]any, platform, pointer string) {
	if !miseOSFilter.MatchString(platform) {
		return
	}
	info.download(fields, platform, pointer, "url", "download_url")
	info.download(fields, platform, pointer, "url_api", "download_api")
	extras, _ := fields["additional_artifacts"].([]any)
	for i, item := range extras {
		artifact, _ := item.(map[string]any)
		info.download(artifact, platform, fmt.Sprintf("%s.additional_artifacts[%d]", pointer, i), "url", "additional_download")
	}
}

// mise writes quoted "platforms.<target>" keys. Older or hand-written
// declarations may instead have a nested platforms table.
func (info *toolInfo) lockSources(key string, entry map[string]any) {
	for _, field := range slices.Sorted(maps.Keys(entry)) {
		table, _ := entry[field].(map[string]any)
		if platform, ok := strings.CutPrefix(field, "platforms."); ok {
			info.platform(table, platform, key+"."+fmt.Sprintf("%q", field))
		} else if field == "platforms" {
			for _, platform := range slices.Sorted(maps.Keys(table)) {
				v, _ := table[platform].(map[string]any)
				info.platform(v, platform, key+".platforms."+platform)
			}
		}
	}
	provenance, _ := entry["provenance"].(map[string]any)
	if repo, ok := provenance["repository"].(string); ok {
		if !strings.Contains(repo, "://") && strings.Contains(strings.SplitN(repo, "/", 2)[0], ".") {
			repo = "https://" + repo
		}
		if clean := downloadURL(repo); clean != "" {
			info.sources = append(info.sources, model.ToolSource{Kind: "repository", Status: "recorded_provenance", SafeURL: clean, Pointer: key + ".provenance.repository"})
		}
	}
}

// Corepack selects distribution packages by manager and major version.
// Its mappings do not apply to the same short names in other managers.
func corepackSource(name, version string) toolInfo {
	info := toolInfo{generic: true, pointer: "/packageManager"}
	if clean := downloadURL(version); clean != "" {
		info.directURL = clean
		info.sources = []model.ToolSource{{Kind: "download_url", SafeURL: clean, Redacted: clean != version, Status: "declared", Pointer: info.pointer}}
		return info
	}
	switch name {
	case "npm", "pnpm":
		info.backend = "npm:" + name
	case "yarn":
		if strings.HasPrefix(version, "1.") {
			info.backend = "npm:yarn"
		}
	}
	return info
}

var exactToolRelease = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}([-+][a-zA-Z0-9._-]+)?$`)
var fullNPMVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+($|[-+])`)
var npmToolName = regexp.MustCompile(`^(@[a-zA-Z0-9_-][a-zA-Z0-9._-]*/)?[a-zA-Z0-9_-][a-zA-Z0-9._-]*$`)

type toolRegistry struct{ typ, base string }

var toolRegistries = map[string]toolRegistry{
	"npm":    {"npm", "https://registry.npmjs.org"},
	"pipx":   {"pypi", "https://pypi.org/simple"},
	"pypi":   {"pypi", "https://pypi.org/simple"},
	"gem":    {"gem", "https://rubygems.org"},
	"cargo":  {"cargo", "https://crates.io"},
	"dotnet": {"nuget", "https://api.nuget.org/v3/index.json"},
}

// A platform download is not generally a registry. Only a matching npm
// artifact path supplies a registry prefix, including a private proxy path.
func npmRegistry(raw, name, version string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	_, base, scoped := strings.Cut(name, "/")
	if !scoped {
		base = name
	}
	prefix, ok := strings.CutSuffix(u.Path, "/"+name+"/-/"+base+"-"+version+".tgz")
	if !ok {
		return ""
	}
	u.Path = prefix
	u.RawPath = ""
	return safeurl.Clean(u.String())
}

func (info toolInfo) apply(r *model.VersionRequirement) {
	r.Integrity = info.integrity
	r.Sources = info.sources
	backend, name, ok := strings.Cut(info.backend, ":")
	if !ok || info.opaque || info.invalidRegistry {
		return
	}
	switch backend {
	case "github", "ubi", "gitlab":
		host := "github.com"
		if backend == "gitlab" {
			host = "gitlab.com"
		}
		if repo := common.RepositoryHomepage("https://" + host + "/" + name); repo != "" {
			r.Sources = append(r.Sources, model.ToolSource{Kind: "release_repository", Status: "declared", SafeURL: repo, Pointer: info.pointer})
		}
		return
	}
	registry, ok := toolRegistries[backend]
	if !ok || (registry.typ == "npm" && !npmToolName.MatchString(name)) || (registry.typ != "npm" && !common.PlainToolName(name)) {
		return
	}
	location := model.ToolSource{Kind: "registry", Status: "ecosystem_inferred", SafeURL: registry.base, Pointer: info.pointer}
	if info.registry != nil {
		location = *info.registry
	}
	for _, source := range r.Sources {
		if source.Kind != "download_url" || info.registry != nil {
			continue
		}
		if registry.typ != "npm" {
			return
		}
		base := npmRegistry(source.SafeURL, name, r.Requirement)
		if base == "" || location.Status == "artifact_inferred" && location.SafeURL != base {
			return
		}
		location.SafeURL = base
		location.Status = "artifact_inferred"
		location.Pointer = source.Pointer
	}
	r.Sources = append(r.Sources, location)
	if !exactToolRelease.MatchString(r.Requirement) {
		return
	}
	var p *packageurl.PackageURL
	if registry.typ == "npm" {
		if !semver.IsValid("v"+r.Requirement) || !fullNPMVersion.MatchString(r.Requirement) {
			return
		}
		ns, base, scoped := strings.Cut(name, "/")
		if !scoped {
			ns, base = "", name
		}
		p = packageurl.NewPackageURL("npm", ns, base, r.Requirement, nil, "")
	} else {
		if r.Relation != "resolved" {
			return
		}
		p = packageurl.NewPackageURL(registry.typ, "", name, r.Requirement, nil, "")
	}
	if location.SafeURL != registry.base {
		p.Qualifiers = packageurl.QualifiersFromMap(map[string]string{"repository_url": location.SafeURL})
	}
	r.PURL = p.ToString()
	r.PURLBasis = "declared_backend"
	if info.generic {
		r.PURLBasis = "ecosystem_inferred"
	}
}

// Only interpret documented backend options. A customized but unreadable
// source must suppress the default, even when a version is fully pinned.
func (info *toolInfo) options(options map[string]any, pointer string) {
	backend, _, _ := strings.Cut(info.backend, ":")
	for _, k := range []string{"git", "repo", "url", "registry_name", "index_url", "registry", "api_url"} {
		if _, set := options[k]; set {
			info.opaque = true
			if k == "url" {
				info.download(options, "", pointer, k, "download_url")
			}
		}
	}
	key := "registry_url"
	if backend == "gem" {
		key = "source"
	}
	raw, ok := options[key]
	if !ok {
		return
	}
	v, _ := raw.(string)
	if backend == "pypi" || backend == "pipx" {
		v = strings.TrimSuffix(strings.TrimSuffix(v, "/"), "/{}")
		v = strings.TrimSuffix(v, "/pypi/{}/json")
	}
	clean := strings.TrimRight(downloadURL(v), "/")
	// A readable tool-level override supersedes an opaque inherited template.
	info.invalidRegistry = clean == ""
	if info.invalidRegistry {
		return
	}
	info.registry = &model.ToolSource{Kind: "registry", Status: "declared", SafeURL: clean, Pointer: pointer + "." + key}
}

var devboxFlake = regexp.MustCompile(`^github:([A-Za-z0-9_-]+/[A-Za-z0-9_-][A-Za-z0-9._-]*)/([a-fA-F0-9]{40})#[^#]+$`)

// The installer plugin may have its own repository unrelated to the package.
func (info *toolInfo) plugin(value any, pointer string) {
	info.generic = true
	info.backend = ""
	raw, _ := value.(string)
	if clean := downloadURL(raw); clean != "" {
		info.sources = append(info.sources, model.ToolSource{Kind: "installer_plugin", SafeURL: clean, Status: "declared", Pointer: pointer})
	}
}
