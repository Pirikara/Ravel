package enrich

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
	packageurl "github.com/package-url/packageurl-go"
)

// Tool queries are opt-in. The caller's registry is the only request target.
// Neither a short tool name nor a distribution URL establishes a package.
func enrichTools(ctx context.Context, doc *model.Document, ecosystem, registry string, client *http.Client, now func() time.Time, remaining int) {
	type query struct{ name, version, download string }
	cache := map[query]metadataResult{}
	// Only replace issues for the precise lookups attempted again. Other
	// versions and registries can share a tool name and project scope.
	retried := map[string]bool{}
	var issues []model.Issue
	for i := range doc.Tools {
		tool := &doc.Tools[i]
		if tool.PURL == "" || tool.Relation != "resolved" && tool.Relation != "selection" {
			continue
		}
		p, err := packageurl.FromString(tool.PURL)
		if err != nil || p.Version == "" || p.Version != tool.Requirement || p.Subpath != "" {
			continue
		}
		var registries, downloads []string
		redacted := false
		for _, s := range tool.Sources {
			switch s.Kind {
			case "registry":
				registries = append(registries, canonicalRegistry(s.SafeURL))
			case "download_url":
				redacted = redacted || s.Redacted
				if !slices.Contains(downloads, s.SafeURL) {
					downloads = append(downloads, s.SafeURL)
				}
			}
		}
		if len(registries) != 1 || registries[0] != registry && !(ecosystem == "pypi" && registries[0] == registry+"/simple") {
			continue
		}
		key := query{name: p.Name, version: p.Version}
		if len(key.version) > 128 || len(key.name) > 256 || len(p.Namespace) > 256 || key.name == "." || key.name == ".." {
			continue
		}
		var collector, pointer string
		switch ecosystem {
		case "npm":
			if p.Type != "npm" || len(downloads) > 1 {
				continue
			}
			if p.Namespace != "" {
				key.name = p.Namespace + "/" + p.Name
			}
			if !npmNamePart.MatchString(key.name) || !npmVersionPart.MatchString(key.version) {
				continue
			}
			if len(downloads) == 1 {
				key.download = downloads[0]
				if !strings.HasPrefix(key.download, registry+"/") || safeurl.Clean(key.download) != key.download {
					continue
				}
			}
			collector, pointer = "npm-registry-api", "/repository"
		case "pypi":
			if p.Type != "pypi" || p.Namespace != "" || len(downloads) > 0 || !pythonProjectName.MatchString(key.name) || !pythonVersionPath.MatchString(key.version) {
				continue
			}
			key.name = canonicalPythonName(key.name)
			collector = "pypi-json-api"
		case "rubygems":
			if p.Type != "gem" || p.Namespace != "" || len(downloads) > 0 || !gemPathPart.MatchString(key.name) || !gemPathPart.MatchString(key.version) {
				continue
			}
			collector, pointer = "rubygems-api", "/metadata/source_code_uri"
		default:
			continue
		}
		lookup := common.ID(strings.Join([]string{ecosystem, registry, tool.Scope, tool.Name, tool.PURL, key.download}, "\x00"))
		retried[lookup] = true
		result, hit := cache[key]
		if !hit {
			if remaining <= 0 {
				issues = append(issues, model.Issue{Code: "registry_metadata_request_limit", Name: tool.Name, Scope: tool.Scope, ToolLookup: lookup})
				continue
			}
			remaining--
			switch ecosystem {
			case "npm":
				result = fetchNPM(ctx, client, registry, key.name, key.version, key.download, now)
			case "pypi":
				result = fetchPyPI(ctx, client, registry, key.name, key.version, "", now)
			case "rubygems":
				result = fetchRubyGems(ctx, client, registry, key.name, key.version, "ruby", now)
			}
			cache[key] = result
		}
		if result.Issue != "" {
			issues = append(issues, model.Issue{Code: result.Issue, Name: tool.Name, Scope: tool.Scope, ToolLookup: lookup})
			continue
		}
		if result.Pointer != "" {
			pointer = result.Pointer
		}
		source := model.ToolSource{Kind: "repository", Status: "registry_metadata_candidate", SafeURL: result.Source, Evidence: &model.Evidence{
			Collector: collector, InputPath: result.URL, InputDigest: "sha256:" + result.Digest, Pointer: pointer, Method: "registry-metadata", ObservedAt: result.ObservedAt,
		}}
		if key.download != "" && !redacted && !result.RedactedTarball {
			source.Status = "registry_metadata"
		}
		existing := slices.IndexFunc(tool.Sources, func(s model.ToolSource) bool {
			return s.Kind == "repository" && s.Evidence != nil && s.Evidence.InputPath == result.URL
		})
		if existing < 0 {
			tool.Sources = append(tool.Sources, source)
		} else {
			tool.Sources[existing] = source
		}
	}
	doc.Coverage.Issues = slices.DeleteFunc(doc.Coverage.Issues, func(issue model.Issue) bool {
		return retried[issue.ToolLookup]
	})
	doc.Coverage.Issues = append(doc.Coverage.Issues, issues...)
}
