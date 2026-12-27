package yarn

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Masterminds/semver/v3"
	"gopkg.in/yaml.v3"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

type berryEntry struct {
	Version          string         `yaml:"version"`
	Resolution       string         `yaml:"resolution"`
	Dependencies     map[string]any `yaml:"dependencies"`
	DependenciesMeta map[string]struct {
		Optional bool `yaml:"optional"`
	} `yaml:"dependenciesMeta"`
	PeerDependencies map[string]string `yaml:"peerDependencies"`
	LinkType         string            `yaml:"linkType"`
}

type berryNode struct {
	ref, name, resolution, key string
	line                       int
	entry                      berryEntry
	root                       bool
}

func collectBerry(file, project string, data []byte) (model.Document, error) {
	var entries map[string]yaml.Node
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return model.Document{}, fmt.Errorf("invalid Yarn Berry lockfile: %w", err)
	}
	if _, ok := entries["__metadata"]; !ok {
		return model.Document{}, fmt.Errorf("Yarn Berry lockfile has no __metadata")
	}
	doc := common.NewDocument(file, project, "yarn", data)
	lockEvidence := common.NewEvidenceSource(file, "yarn-berry", data)
	doc.InputSnapshots = []model.InputSnapshot{lockEvidence.Snapshot("yarn-lock-file")}
	descriptors := map[string]berryNode{}
	nodes := []berryNode{}
	for key, raw := range entries {
		if key == "__metadata" {
			continue
		}
		var entry berryEntry
		if err := raw.Decode(&entry); err != nil {
			return model.Document{}, fmt.Errorf("invalid Yarn entry: %w", err)
		}
		name := berryName(entry.Resolution)
		if !classicName.MatchString(name) || entry.Version == "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: "invalid Yarn resolution"})
			continue
		}
		root := strings.HasSuffix(entry.Resolution, "@workspace:.")
		ref := "yarn:" + common.ID(key+"|"+entry.Resolution)
		if root {
			ref = "root"
		}
		node := berryNode{ref: ref, name: name, resolution: entry.Resolution, key: key, line: raw.Line, entry: entry, root: root}
		nodes = append(nodes, node)
		for _, descriptor := range strings.Split(key, ", ") {
			if prior, exists := descriptors[descriptor]; exists && prior.ref != ref {
				descriptors[descriptor] = berryNode{}
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "duplicate_spec", Name: "Yarn descriptor"})
			} else if !exists {
				descriptors[descriptor] = node
			}
		}
	}
	queue := []berryNode{}
	for _, node := range nodes {
		if node.root {
			queue = append(queue, node)
		}
	}
	if len(queue) == 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_direct_dependencies"})
		queue = append(queue, nodes...)
	} else if len(queue) > 1 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_dependency", Name: "Yarn project root"})
	}
	var resolutions map[string]string
	if len(queue) == 1 && queue[0].root {
		manifestPath := filepath.Join(filepath.Dir(file), "package.json")
		if manifestData, err := os.ReadFile(manifestPath); err == nil {
			var m struct {
				Name, Version string
				Resolutions   map[string]json.RawMessage
			}
			if json.Unmarshal(manifestData, &m) == nil && m.Name == queue[0].name {
				resolutions = make(map[string]string)
				for key, raw := range m.Resolutions {
					var value string
					// Without evaluating selector order a parent-specific rule
					// could take precedence over a bare name. Only use the
					// fallback for a manifest consisting of simple rules.
					if !classicName.MatchString(key) {
						resolutions = nil
						break
					}
					if json.Unmarshal(raw, &value) == nil && value != "" {
						resolutions[key] = value
					}
				}
				e := common.Evidence(manifestPath, "yarn-manifest", "", manifestData)
				doc.Root = &model.ProjectIdentity{Name: m.Name, Version: m.Version, Evidence: e, Licenses: licensing.JSONFields(manifestData, e)}
				common.CollectNodeDevelopment(&doc, "root", manifestData, e)
				doc.Sources = append(doc.Sources, manifestPath)
			}
		}
	}
	// Workspaces are applications in their own right. Their membership does
	// not require a dependency from the monorepo root's package.json. Include
	// each locked workspace and its closure without inventing root dependencies.
	for _, node := range nodes {
		if !node.root && strings.HasPrefix(node.resolution, node.name+"@workspace:") {
			queue = append(queue, node)
		}
	}
	manifests := map[string]classicManifest{}
	for _, node := range nodes {
		if !strings.HasPrefix(node.resolution, node.name+"@workspace:") {
			continue
		}
		data, path, err := common.ReadLocalNodeManifest(file, strings.TrimPrefix(node.resolution, node.name+"@workspace:"))
		var manifest classicManifest
		if err == nil && json.Unmarshal(data, &manifest) == nil && manifest.Name == node.name {
			manifests[node.ref] = manifest
			if !slices.Contains(doc.Sources, path) {
				doc.Sources = append(doc.Sources, path)
			}
		}
	}
	seen := map[string]bool{}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		if seen[node.ref] {
			continue
		}
		seen[node.ref] = true
		if !node.root {
			emitBerryComponent(&doc, file, lockEvidence, node)
		}
		for depName, rawRange := range node.entry.Dependencies {
			rangeText, ok := rawRange.(string)
			if !ok {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: depName})
				continue
			}
			descriptor := berryDescriptor(depName, rangeText)
			target, listed := descriptors[descriptor]
			// A plain root override may replace the requested descriptor in the
			// lock. Never guess by package name or override an ambiguous record.
			if replacement, ok := resolutions[depName]; !listed && ok && strings.HasPrefix(descriptor, depName+"@npm:") {
				target = descriptors[berryDescriptor(depName, replacement)]
			}
			// Relative patch descriptors are bound to the requesting package by Yarn.
			// Only accept the literal bound key present in this lockfile.
			if target.ref == "" && strings.HasPrefix(rangeText, "patch:") && !strings.Contains(rangeText, "locator=") {
				separator := "::"
				if strings.Contains(rangeText, "::") {
					separator = "&"
				}
				target = descriptors[descriptor+separator+"locator="+url.QueryEscape(node.resolution)]
			}
			if target.ref == "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: depName})
				continue
			}
			condition := ""
			if node.entry.DependenciesMeta[depName].Optional {
				condition = "optional"
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: depName})
			}
			kind := "depends_on"
			if node.root {
				kind = "direct"
			}
			conditions := []string{condition}
			if manifest, ok := manifests[node.ref]; ok {
				// Lockfiles merge these groups. Restore only declarations whose
				// descriptor matches the locked dependency, preserving overlaps.
				conditions = nil
				for _, group := range []struct {
					deps      map[string]string
					condition string
				}{
					{manifest.Dependencies, ""}, {manifest.DevDependencies, "group=dev"}, {manifest.OptionalDependencies, "optional"},
				} {
					if requested, exists := group.deps[depName]; exists && berryDescriptor(depName, requested) == descriptor {
						conditions = append(conditions, group.condition)
					}
				}
				if len(conditions) == 0 {
					conditions = []string{"manifest_dependency_unmatched"}
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "manifest_dependency_unmatched", Name: depName})
				}
			}
			ev := lockEvidence.At(berryRecordPointer(node.key) + "/dependencies/" + berryPointer(depName))
			for _, scope := range conditions {
				doc.Edges = append(doc.Edges, model.Edge{From: node.ref, To: target.ref, Kind: kind, Condition: scope, Evidence: ev})
			}
			queue = append(queue, target)
		}
	}
	common.Finalize(&doc)
	return doc, nil
}

func emitBerryComponent(doc *model.Document, file string, lockEvidence common.EvidenceSource, node berryNode) {
	ev := lockEvidence.At(berryRecordPointer(node.key))
	ev.Line = node.line
	local := strings.Contains(node.resolution, "@workspace:") || node.entry.LinkType == "soft"
	component := model.Component{ID: node.ref, Kind: "package", Name: node.name, Version: node.entry.Version, Evidence: []model.Evidence{ev}}
	if local {
		component.Kind = "application"
		if node.entry.Version == "0.0.0-use.local" {
			loadBerryWorkspaceVersion(doc, file, node, &component)
		}
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: node.ref, Kind: "local", Status: "declared", Evidence: ev})
	} else {
		source := berrySource(node.resolution)
		// The resolved npm locator identifies a package even when Yarn
		// omits the registry. An alias descriptor may name another package.
		if archive, ok := berryNpmLocator(node); ok {
			if archive == "" {
				component.PURL = common.NpmPURL(node.name, node.entry.Version)
				component.PURLBasis = "ecosystem_inferred"
			} else {
				source = archive
			}
		} else if source == "" {
			// Do not fall back to a public registry for opaque or patched locators.
			component.RegistryAmbiguous = true
		}
		if source == "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: node.name})
		} else {
			kind := "download_url"
			if strings.Contains(node.resolution, "@git+") {
				kind = "vcs"
			}
			clean := safeurl.Clean(source)
			if clean == "" && kind == "download_url" {
				clean = safeurl.CleanNpmArtifact(source, node.name, node.entry.Version)
			}
			if clean == "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_source", Name: node.name})
			} else {
				doc.Origins = append(doc.Origins, model.Origin{Occurrence: node.ref, Kind: kind, SafeURL: clean, Status: "declared", Evidence: ev})
			}
		}
	}
	doc.Components = append(doc.Components, component)
	if len(node.entry.PeerDependencies) > 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: "peer dependencies of " + node.name})
	}
}

func loadBerryWorkspaceVersion(doc *model.Document, lockfile string, node berryNode, component *model.Component) {
	component.Version = ""
	prefix := node.name + "@workspace:"
	if !strings.HasPrefix(node.resolution, prefix) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_version_unresolved", Name: node.name})
		return
	}
	relative := strings.TrimPrefix(node.resolution, prefix)
	if relative == "" || filepath.IsAbs(relative) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_version_unresolved", Name: node.name})
		return
	}
	base := filepath.Dir(lockfile)
	manifestPath := filepath.Join(base, relative, "package.json")
	realBase, baseErr := filepath.EvalSymlinks(base)
	realManifest, manifestErr := filepath.EvalSymlinks(manifestPath)
	if baseErr != nil || manifestErr != nil {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_version_unresolved", Name: node.name})
		return
	}
	within, err := filepath.Rel(realBase, realManifest)
	if err != nil || within == ".." || strings.HasPrefix(within, ".."+string(filepath.Separator)) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_version_unresolved", Name: node.name})
		return
	}
	info, err := os.Stat(realManifest)
	if err != nil || info.IsDir() || info.Size() > 1<<20 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_version_unresolved", Name: node.name})
		return
	}
	data, err := os.ReadFile(realManifest)
	if err != nil {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_version_unresolved", Name: node.name})
		return
	}
	if !slices.Contains(doc.Sources, realManifest) {
		doc.Sources = append(doc.Sources, realManifest)
	}
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &manifest) != nil || manifest.Name != node.name || manifest.Version == "" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "workspace_manifest_mismatch", Name: node.name})
		return
	}
	component.Version = manifest.Version
	common.CollectNodeDevelopment(doc, component.ID, data, common.Evidence(realManifest, "yarn-workspace-manifest", "", data))
	component.Licenses = licensing.JSONFields(data, common.Evidence(realManifest, "yarn-workspace-manifest", "", data))
	component.Evidence = append(component.Evidence, common.Evidence(realManifest, "yarn-workspace-manifest", "/version", data))
}

func berryName(resolution string) string {
	if strings.HasPrefix(resolution, "@") {
		at := strings.Index(resolution[1:], "@")
		if at < 0 {
			return ""
		}
		return resolution[:at+1]
	}
	at := strings.IndexByte(resolution, '@')
	if at <= 0 {
		return ""
	}
	return resolution[:at]
}

func berryNpmLocator(node berryNode) (archive string, ok bool) {
	ref := strings.TrimPrefix(node.resolution, node.name+"@")
	if virtual, found := strings.CutPrefix(ref, "virtual:"); found {
		context, inner, bound := strings.Cut(virtual, "#")
		if !bound || context == "" {
			return "", false
		}
		ref = inner
	}
	selector, params, hasParams := strings.Cut(ref, "::")
	if selector != "npm:"+node.entry.Version {
		return "", false
	}
	if _, err := semver.StrictNewVersion(node.entry.Version); err != nil {
		return "", false
	}
	if !hasParams {
		return "", true
	}
	values, err := url.ParseQuery(params)
	urls := values["__archiveUrl"]
	if err != nil || len(urls) != 1 || urls[0] == "" {
		return "", false
	}
	return urls[0], true
}

func berrySource(resolution string) string {
	name := berryName(resolution)
	if name == "" {
		return ""
	}
	value := strings.TrimPrefix(resolution, name+"@")
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		return value
	}
	if strings.HasPrefix(value, "git+") {
		candidate := strings.TrimPrefix(value, "git+")
		if parsed, err := url.Parse(candidate); err == nil && parsed.Host != "" {
			return candidate
		}
	}
	return ""
}

func berryDescriptor(name, rangeText string) string {
	if strings.Contains(rangeText, ":") {
		return name + "@" + rangeText
	}
	return name + "@npm:" + rangeText
}

func berryPointer(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "~", "~0"), "/", "~1")
}

var berryLocatorURL = regexp.MustCompile(`(?:https?|ssh|git)://[^\s,]+`)

// Keep addressable record keys only when doing so preserves URL redaction.
// Unsafe/credential-bearing locators retain a digest and source line instead.
func berryRecordPointer(key string) string {
	decoded := key
	for i := 0; i < 4; i++ {
		for _, raw := range berryLocatorURL.FindAllString(decoded, -1) {
			if safeurl.Clean(raw) != raw {
				return "/entries/" + common.ID(key)
			}
		}
		next, err := url.QueryUnescape(decoded)
		if err != nil || next == decoded {
			break
		}
		decoded = next
	}
	return "/" + berryPointer(key)
}
