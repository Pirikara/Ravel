package pnpm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

type lockDocument struct {
	LockfileVersion      string                  `yaml:"lockfileVersion"`
	Importers            map[string]importer     `yaml:"importers"`
	Dependencies         map[string]imported     `yaml:"dependencies"`
	DevDependencies      map[string]imported     `yaml:"devDependencies"`
	OptionalDependencies map[string]imported     `yaml:"optionalDependencies"`
	Packages             map[string]packageEntry `yaml:"packages"`
	Snapshots            map[string]snapshot     `yaml:"snapshots"`
}

type importer struct {
	Dependencies               map[string]imported `yaml:"dependencies"`
	DevDependencies            map[string]imported `yaml:"devDependencies"`
	OptionalDependencies       map[string]imported `yaml:"optionalDependencies"`
	ConfigDependencies         map[string]imported `yaml:"configDependencies"`
	PackageManagerDependencies map[string]imported `yaml:"packageManagerDependencies"`
}

type imported struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

type packageEntry struct {
	Name       string `yaml:"name"`
	Version    string `yaml:"version"`
	Resolution struct {
		Integrity string `yaml:"integrity"`
		Tarball   string `yaml:"tarball"`
		Directory string `yaml:"directory"`
		Type      string `yaml:"type"`
	} `yaml:"resolution"`
	OS                   []string          `yaml:"os"`
	CPU                  []string          `yaml:"cpu"`
	Libc                 stringOrStrings   `yaml:"libc"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

func (entry *packageEntry) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			field, value := node.Content[i].Value, node.Content[i+1]
			if field != "name" && field != "version" {
				continue
			}
			if value.Kind == yaml.AliasNode && value.Alias != nil {
				value = value.Alias
			}
			if value.Kind != yaml.ScalarNode || value.Tag != "!!str" && value.Tag != "!!null" {
				return fmt.Errorf("package metadata %s must be a string", field)
			}
		}
	}
	type plainEntry packageEntry
	var decoded plainEntry
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*entry = packageEntry(decoded)
	return nil
}

// pnpm lockfiles contain both libc: glibc and libc: [glibc]. Keep both
// representations without silently coercing booleans, numbers, or mappings.
type stringOrStrings []string

func (values *stringOrStrings) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		*values = []string{node.Value}
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("expected a string or string array for libc")
	}
	result := make([]string, 0, len(node.Content))
	for _, item := range node.Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
			return fmt.Errorf("expected strings in libc array")
		}
		result = append(result, item.Value)
	}
	*values = result
	return nil
}

type snapshot struct {
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

type occurrence struct {
	ref, key, condition string
	snapshot            snapshot
}

var escapePointer = strings.NewReplacer("~", "~0", "/", "~1")
var packageName = regexp.MustCompile(`^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+$`)
var packageVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*$`)

func runtimeKey(key string) (string, string, bool) {
	name, version, ok := strings.Cut(key, "@runtime:")
	core, _, _ := strings.Cut(version, "-")
	core, _, _ = strings.Cut(core, "+")
	return name, version, ok && common.IsJSRuntime(name) && strings.Count(core, ".") == 2 && semver.IsValid("v"+version)
}

func sameImporterSpecifiers(locked map[string]imported, declared map[string]string) bool {
	if len(locked) != len(declared) {
		return false
	}
	for name, specifier := range declared {
		entry, ok := locked[name]
		if !ok || entry.Specifier != specifier {
			return false
		}
	}
	return true
}

var inlineTarballQuery = regexp.MustCompile(`(?m)^([ \t]+resolution:[ \t]*\{[ \t]*(?:integrity:[ \t]*[a-zA-Z0-9+/=._-]+,[ \t]*)?tarball:[ \t]*)(https?://[^\s'"\[\]{},?#]+\?[^\s'"\[\]{},]*)([ \t]*\}[ \t]*\r?)$`)

func decodeLocks(data []byte) ([]lockDocument, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var documents []lockDocument
	for {
		var lock lockDocument
		err := decoder.Decode(&lock)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid pnpm-lock.yaml: %w", err)
		}
		if !strings.HasPrefix(lock.LockfileVersion, "9.") && !strings.HasPrefix(lock.LockfileVersion, "6.") {
			return nil, fmt.Errorf("unsupported pnpm lockfile version %q", lock.LockfileVersion)
		}
		if strings.HasPrefix(lock.LockfileVersion, "9.") && len(lock.Importers) == 0 {
			return nil, fmt.Errorf("pnpm lockfile has no project importers")
		}
		documents = append(documents, lock)
	}
	if len(documents) == 0 {
		return nil, fmt.Errorf("empty pnpm lockfile")
	}
	return documents, nil
}

func Collect(file, project string) (model.Document, error) {
	return collect(file, project, nil)
}

func collect(file, project string, storePaths map[string]string) (model.Document, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return model.Document{}, err
	}
	documents, err := decodeLocks(data)
	if err != nil && bytes.Contains(data, []byte("?")) && inlineTarballQuery.Match(data) {
		// pnpm can emit unquoted query strings in flow mappings. yaml.v3
		// interprets '?' as syntax. Retry just this emitted form and keep
		// the original bytes for all evidence and document digests.
		documents, err = decodeLocks(inlineTarballQuery.ReplaceAll(data, []byte("${1}'${2}'${3}")))
	}
	if err != nil {
		return model.Document{}, err
	}
	doc := common.NewDocument(file, project, "pnpm", data)
	lockEvidence := common.NewEvidenceSource(file, "pnpm-lock", data)
	if len(documents) == 1 && documents[0].LockfileVersion == "9.0" {
		doc.InputSnapshots = []model.InputSnapshot{lockEvidence.Snapshot("pnpm-lock-file")}
	}
	var manifest struct {
		DevEngines           struct{ Runtime json.RawMessage }
		Name                 string            `json:"name"`
		Version              string            `json:"version"`
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	manifestLoaded := false
	manifestPath := filepath.Join(filepath.Dir(file), "package.json")
	if manifestData, err := os.ReadFile(manifestPath); err == nil {
		doc.Sources = append(doc.Sources, manifestPath)
		if json.Unmarshal(manifestData, &manifest) == nil {
			manifestLoaded = true
		} else {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "manifest_freshness_unverified"})
		}
		// pnpm materializes devEngines.runtime in the importer as a dev dependency.
		if manifestLoaded {
			requests, _, err := common.JSRuntimeRequests(manifest.DevEngines.Runtime)
			if err == nil {
				for _, request := range requests {
					if common.IsJSRuntime(request.Name) && request.OnFail == "download" && common.StaticJSVersion(request.Version) {
						if manifest.DevDependencies == nil {
							manifest.DevDependencies = map[string]string{}
						}
						if _, exists := manifest.DevDependencies[request.Name]; !exists {
							manifest.DevDependencies[request.Name] = "runtime:" + request.Version
						}
					}
				}
			}
		}
		if manifestLoaded && manifest.Name != "" {
			manifestEvidence := common.NewEvidenceSource(manifestPath, "pnpm-manifest", manifestData)
			doc.Root = &model.ProjectIdentity{Name: manifest.Name, Version: manifest.Version,
				Evidence: manifestEvidence.At("/name"), Licenses: licensing.JSONFields(manifestData, manifestEvidence.At(""))}
			common.CollectNodeDevelopment(&doc, "root", manifestData, manifestEvidence.At(""))
		}
	}
	if len(documents) > 1 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: "boot dependencies"})
	}
	for documentIndex, lock := range documents {
		byKey := map[string]occurrence{}
		runtimeRecords := map[string]bool{}
		if strings.HasPrefix(lock.LockfileVersion, "6.") {
			// pnpm 8 stores dependency edges on each package and may use top-level
			// dependency groups instead of an importers map for a single project.
			if len(lock.Importers) == 0 {
				lock.Importers = map[string]importer{".": {
					Dependencies: lock.Dependencies, DevDependencies: lock.DevDependencies,
					OptionalDependencies: lock.OptionalDependencies,
				}}
			}
			for key, pkg := range lock.Packages {
				normalized := strings.TrimPrefix(key, "/")
				if _, exists := byKey[normalized]; exists {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_dependency", Name: normalized})
					continue
				}
				base := strings.SplitN(normalized, "(", 2)[0]
				snap := snapshot{Dependencies: pkg.Dependencies, OptionalDependencies: pkg.OptionalDependencies}
				byKey[normalized] = addPackage(&doc, file, storePaths, lockEvidence, documentIndex, "packages", key, base, pkg, snap)
			}
		} else {
			hasSnapshot := make(map[string]bool, len(lock.Snapshots))
			for key, snap := range lock.Snapshots {
				base := strings.SplitN(key, "(", 2)[0]
				hasSnapshot[base] = true
				pkg, exists := lock.Packages[base]
				if !exists {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: "snapshot without package metadata"})
					continue
				}
				if _, _, ok := runtimeKey(key); ok {
					runtimeRecords[key] = false
					continue
				}
				occ := addPackage(&doc, file, storePaths, lockEvidence, documentIndex, "snapshots", key, base, pkg, snap)
				byKey[key] = occ
			}
			for key, pkg := range lock.Packages {
				if !hasSnapshot[key] {
					if _, _, ok := runtimeKey(key); ok {
						runtimeRecords[key] = false
					} else {
						byKey[key] = addPackage(&doc, file, storePaths, lockEvidence, documentIndex, "packages", key, key, pkg, snapshot{})
					}
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unreachable_graph", Name: "package without snapshot"})
				}
			}
		}
		if documentIndex == len(documents)-1 && manifestLoaded {
			if root, ok := lock.Importers["."]; ok &&
				(!sameImporterSpecifiers(root.Dependencies, manifest.Dependencies) ||
					!sameImporterSpecifiers(root.DevDependencies, manifest.DevDependencies) ||
					!sameImporterSpecifiers(root.OptionalDependencies, manifest.OptionalDependencies)) {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "manifest_freshness_unverified"})
			}
		}
		registryAliases := map[string][]occurrence{}
		for key, occ := range byKey {
			if _, _, host, ok := splitRegistryPackage(strings.SplitN(key, "(", 2)[0]); ok && occ.ref != "" {
				alias := strings.TrimPrefix(key, host+"/")
				registryAliases[alias] = append(registryAliases[alias], occ)
			}
		}
		resolve := func(name, version string) occurrence {
			// Alias references can contain the full target locator directly,
			// including its peer context, rather than a bare version.
			if occ, ok := byKey[version]; ok {
				return occ
			}
			key := name + "@" + version
			if _, ok := runtimeRecords[key]; ok {
				return occurrence{}
			}
			if strings.HasPrefix(version, "npm:") {
				key = strings.TrimPrefix(version, "npm:")
			}
			if occ, ok := byKey[key]; ok {
				return occ
			}
			if matches := registryAliases[key]; len(matches) == 1 {
				return matches[0]
			} else if len(matches) > 1 {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_dependency", Name: name})
				return occurrence{}
			}
			if strings.HasPrefix(version, "link:") || strings.HasPrefix(version, "workspace:") {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: "local workspace dependency"})
				return occurrence{}
			}
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: name})
			return occurrence{}
		}
		for _, occ := range byKey {
			for name, version := range occ.snapshot.Dependencies {
				if to := resolve(name, version); to.ref != "" {
					appendEdge(&doc, lockEvidence.At("/snapshots"), occ.ref, to.ref, "depends_on", join(occ.condition, to.condition))
				}
			}
			for name, version := range occ.snapshot.OptionalDependencies {
				if to := resolve(name, version); to.ref != "" {
					appendEdge(&doc, lockEvidence.At("/snapshots"), occ.ref, to.ref, "depends_on", join(occ.condition, to.condition, "optional"))
				}
			}
		}
		members := linkedMembers(&doc, lock, file, documentIndex, lockEvidence)
		for _, path := range slices.Sorted(maps.Keys(lock.Importers)) {
			importer := lock.Importers[path]
			condition := ""
			if path != "." {
				condition = "workspace=" + path
			}
			if documentIndex < len(documents)-1 {
				condition = join(condition, "boot")
			}
			for _, group := range []struct {
				field     string
				deps      map[string]imported
				condition string
			}{{"dependencies", importer.Dependencies, ""}, {"devDependencies", importer.DevDependencies, "group=dev"}, {"configDependencies", importer.ConfigDependencies, ""}, {"packageManagerDependencies", importer.PackageManagerDependencies, ""}, {"optionalDependencies", importer.OptionalDependencies, "optional"}} {
				for _, name := range slices.Sorted(maps.Keys(group.deps)) {
					item := group.deps[name]
					key := name + "@" + item.Version
					pointer := fmt.Sprintf("/documents/%d/importers/%s/%s/%s/version", documentIndex, escapePointer.Replace(path), group.field, escapePointer.Replace(name))
					if _, ok := runtimeRecords[key]; ok {
						_, version, _ := runtimeKey(key)
						common.RecordRuntime(&doc, name, version, "resolved", join(condition, group.condition), lockEvidence.At(pointer))
						runtimeRecords[key] = true
						continue
					}
					var to occurrence
					if strings.HasPrefix(item.Version, "link:") {
						to.ref = members[linkedDirectory(path, item.Version)]
						if to.ref == "" {
							doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: "local workspace dependency"})
							continue
						}
					} else {
						to = resolve(name, item.Version)
					}
					if to.ref != "" {
						from, kind := "root", "direct"
						if id := members[path]; id != "" {
							from, kind = id, "depends_on"
						}
						appendEdge(&doc, lockEvidence.At(pointer), from, to.ref, kind, join(condition, to.condition, group.condition))
					}
				}
			}
			if condition != "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: path})
			}
		}
		for _, key := range slices.Sorted(maps.Keys(runtimeRecords)) {
			if !runtimeRecords[key] {
				name, version, _ := runtimeKey(key)
				pointer := fmt.Sprintf("/documents/%d/packages/%s", documentIndex, key)
				common.RecordRuntime(&doc, name, version, "resolved", "package-record", lockEvidence.At(pointer))
			}
		}
	}
	common.Finalize(&doc)
	return doc, nil
}

func addPackage(doc *model.Document, file string, storePaths map[string]string, lockEvidence common.EvidenceSource, documentIndex int, field, key, base string, pkg packageEntry, snap snapshot) occurrence {
	identity, ok := identifyPackage(base, pkg)
	if !ok && storePaths != nil {
		identity, ok = storeDirectory(base, pkg)
	}
	if !ok {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unresolved_dependency", Name: "invalid package key"})
		return occurrence{}
	}
	name, version := identity.name, identity.version
	ref := "pnpm:" + common.ID(fmt.Sprintf("%d|%s", documentIndex, key))
	ev := lockEvidence.At(fmt.Sprintf("/documents/%d/%s/%s", documentIndex, field, strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")))
	metadataKey := key
	if field == "snapshots" {
		metadataKey = base
	}
	metadataPointer := fmt.Sprintf("/documents/%d/packages/%s", documentIndex, strings.ReplaceAll(strings.ReplaceAll(metadataKey, "~", "~0"), "/", "~1"))
	metadataEvidence := lockEvidence.At(metadataPointer)
	platform := strings.Join(append(append(append([]string{}, pkg.OS...), pkg.CPU...), pkg.Libc...), "/")
	component := model.Component{ID: ref, Kind: "package", Name: name, Version: version, Platform: platform, Hashes: common.Integrity(pkg.Resolution.Integrity), Evidence: []model.Evidence{ev}}
	// An absent version is usable only for a local snapshot whose exact
	// locator can be paired with an independently observed manifest.
	if storePaths != nil && (version != "" || identity.localPath != "") &&
		(pkg.Name == "" || pkg.Name == name) && (pkg.Version == "" || pkg.Version == version) {
		storePaths[ref] = storeManifest(key, name)
	}
	// Locator keys can contain URL parameters or absolute build paths.
	// Keep the original file digest and point to the containing section.
	hideKey := (strings.Contains(key, "://") && strings.ContainsAny(key, "?#")) || (storePaths != nil && identity.localPath != "")
	if hideKey {
		component.Evidence[0].Pointer = fmt.Sprintf("/documents/%d/%s", documentIndex, field)
		metadataEvidence.Pointer = fmt.Sprintf("/documents/%d/packages", documentIndex)
	}
	if storePaths != nil && identity.localPath != "" {
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", Status: "declared", Evidence: metadataEvidence})
	} else if identity.directory {
		component.Kind = "application"
		if component.Version == "" && !collectLocalIdentity(doc, file, identity.localPath, &component) {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "local_package_identity_unresolved", Name: name})
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "version_unresolved", Name: name})
		}
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", LocalPath: identity.localPath, Status: "declared", Evidence: metadataEvidence})
	} else if identity.localPath != "" {
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", LocalPath: identity.localPath, Status: "declared", Evidence: metadataEvidence})
	} else if common.DefaultNpmRegistry(identity.tarball) {
		component.PURL = common.NpmPURL(name, version)
	} else if identity.tarball == "" && (identity.registryHost == "" || strings.EqualFold(identity.registryHost, "registry.npmjs.org")) {
		component.PURL = common.NpmPURL(name, version)
		component.PURLBasis = "ecosystem_inferred"
	}
	if component.Version == "" && !identity.directory {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "version_unresolved", Name: name})
	}
	doc.Components = append(doc.Components, component)
	if identity.registryHost != "" {
		origin := model.Origin{Occurrence: ref, Kind: "registry_identity", Target: identity.registryHost, Status: "declared", Evidence: metadataEvidence}
		if strings.EqualFold(identity.registryHost, "registry.npmjs.org") && identity.tarball == "" {
			origin.SafeURL, origin.Status = "https://registry.npmjs.org", "inferred_from_registry_key"
		} else if identity.tarball == "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "registry_url_unresolved", Name: name})
		}
		doc.Origins = append(doc.Origins, origin)
	}
	condition := ""
	if platform != "" {
		condition = "platform=" + platform
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: name})
	}
	if identity.localPath != "" {
		return occurrence{ref: ref, key: key, condition: condition, snapshot: snap}
	}
	if identity.tarball != "" {
		clean := safeurl.CleanNpmArtifact(identity.tarball, name, version)
		if clean == "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_source", Name: name})
		} else {
			sourceEvidence := metadataEvidence
			if pkg.Resolution.Tarball != "" && !hideKey {
				sourceEvidence = lockEvidence.At(metadataPointer + "/resolution/tarball")
			}
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "download_url", SafeURL: clean, Status: "declared", Evidence: sourceEvidence})
		}
	} else if identity.registryHost == "" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: name})
	}
	return occurrence{ref: ref, key: key, condition: condition, snapshot: snap}
}

type lockedIdentity struct {
	name, version, tarball, localPath, registryHost string
	directory                                       bool
}

func identifyPackage(base string, pkg packageEntry) (lockedIdentity, bool) {
	name, version, ok := splitPackage(base)
	identity := lockedIdentity{name: name, version: version, tarball: pkg.Resolution.Tarball}
	if !ok {
		identity.name, identity.version, identity.registryHost, ok = splitRegistryPackage(base)
	}
	if !ok {
		name, location, named := splitNamedLocation(base, "file:")
		if !named && strings.HasPrefix(base, "file:") {
			name, location, named = pkg.Name, strings.TrimPrefix(base, "file:"), true
		}
		if named && packageName.MatchString(name) {
			if location == "" || pkg.Resolution.Type == "directory" && pkg.Resolution.Directory != location {
				return lockedIdentity{}, false
			}
			identity.name, identity.version, identity.localPath = name, pkg.Version, location
			identity.directory = pkg.Resolution.Type == "directory" && pkg.Resolution.Directory == location
			ok = true
		}
	}
	if !ok {
		if name, location, named := splitNamedHTTP(base); named {
			identity.name, identity.version, ok = name, pkg.Version, true
			if identity.tarball == "" {
				identity.tarball = location
			}
		}
	}
	if !ok && packageName.MatchString(pkg.Name) {
		if identity.tarball == "" && isHTTP(base) {
			identity.tarball = base
		}
		if isHTTP(identity.tarball) || strings.HasPrefix(identity.tarball, "file:") {
			identity.name, identity.version, ok = pkg.Name, pkg.Version, true
		}
	}
	if !ok {
		return lockedIdentity{}, false
	}
	if !packageVersion.MatchString(identity.version) {
		identity.version = ""
	}
	if strings.HasPrefix(identity.tarball, "file:") {
		identity.localPath = strings.TrimPrefix(identity.tarball, "file:")
	}
	return identity, true
}

func splitNamedLocation(key, prefix string) (string, string, bool) {
	if len(key) < 2 {
		return "", "", false
	}
	at := strings.Index(key[1:], "@") + 1
	if at <= 0 || !packageName.MatchString(key[:at]) || !strings.HasPrefix(key[at+1:], prefix) {
		return "", "", false
	}
	return key[:at], strings.TrimPrefix(key[at+1:], prefix), true
}

func splitRegistryPackage(key string) (string, string, string, bool) {
	host, rest, found := strings.Cut(key, "/")
	if !found || strings.HasSuffix(host, ":") || strings.ContainsAny(host, "@\\?#\x00\r\n\t ") {
		return "", "", "", false
	}
	parsed, err := url.Parse("https://" + host)
	if err != nil || parsed.User != nil || strings.Trim(parsed.Hostname(), ".") == "" || parsed.Path != "" {
		return "", "", "", false
	}
	name, version, ok := splitPackage(rest)
	return name, version, host, ok
}

func isHTTP(location string) bool {
	return (strings.HasPrefix(location, "https://") || strings.HasPrefix(location, "http://")) && safeurl.Clean(location) != ""
}

// A link is relative to its importer. Membership alone does not imply a dependency.
func linkedDirectory(importer, version string) string {
	target, ok := strings.CutPrefix(version, "link:")
	if !ok || target == "" || filepath.IsAbs(target) || !filepath.IsLocal(importer) ||
		strings.ContainsAny(importer+target, "\\\x00\r\n") {
		return ""
	}
	dir := filepath.ToSlash(filepath.Join(importer, target))
	if dir == "." || !filepath.IsLocal(dir) {
		return ""
	}
	return dir
}

func linkedMembers(doc *model.Document, lock lockDocument, file string, index int, evidence common.EvidenceSource) map[string]string {
	targets := map[string]bool{}
	for path, imp := range lock.Importers {
		for _, group := range []map[string]imported{imp.Dependencies, imp.DevDependencies, imp.OptionalDependencies} {
			for _, item := range group {
				dir := linkedDirectory(path, item.Version)
				if _, ok := lock.Importers[dir]; dir != "" && ok {
					targets[dir] = true
				}
			}
		}
	}
	ids := map[string]string{}
	for _, dir := range slices.Sorted(maps.Keys(targets)) {
		pointer := fmt.Sprintf("/documents/%d/importers/%s", index, escapePointer.Replace(dir))
		ev := evidence.At(pointer)
		id := "pnpm:" + common.ID("workspace|"+pointer)
		c := model.Component{ID: id, Kind: "application", Evidence: []model.Evidence{ev}}
		if !collectLocalIdentity(doc, file, dir, &c) {
			continue
		}
		if c.Version == "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "version_unresolved", Name: c.Name})
		}
		doc.Components = append(doc.Components, c)
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: id, Kind: "local", LocalPath: dir, Status: "declared", Evidence: ev})
		ids[dir] = id
	}
	return ids
}

// A directory record must confirm its locked name and supply a release.
// A linked importer can use an alias. Its manifest is authoritative, even
// when it omits a version.
func collectLocalIdentity(doc *model.Document, lockfile, directory string, component *model.Component) bool {
	data, input, err := common.ReadLocalNodeManifest(lockfile, directory)
	if err != nil {
		return false
	}
	var manifest struct {
		DevEngines struct{ Runtime json.RawMessage }
		Name       string `json:"name"`
		Version    string `json:"version"`
	}
	raw := data
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if json.Unmarshal(data, &manifest) != nil || !packageName.MatchString(manifest.Name) {
		return false
	}
	pointer := "/version"
	if component.Name == "" {
		component.Name = manifest.Name
		pointer = "/name"
	} else if manifest.Name != component.Name || manifest.Version == "" {
		return false
	}
	component.Version = manifest.Version
	ev := common.Evidence(input, "pnpm-local-manifest", pointer, raw)
	ev.Method = "source-analysis"
	component.Evidence = append(component.Evidence, ev)
	ev.Pointer = ""
	component.Licenses = licensing.JSONFields(data, ev)
	common.CollectNodeDevelopment(doc, component.ID, data, ev)
	doc.Sources = append(doc.Sources, input)
	return true
}

func splitPackage(key string) (string, string, bool) {
	at := strings.LastIndex(key, "@")
	if at <= 0 || at == len(key)-1 {
		return "", "", false
	}
	name, version := key[:at], key[at+1:]
	if !packageName.MatchString(name) || !packageVersion.MatchString(version) {
		return "", "", false
	}
	return name, version, true
}

// A named URL pin is a distinct occurrence even when its declared version is
// also available from a registry. The URL itself is not a package version.
func splitNamedHTTP(key string) (string, string, bool) {
	if len(key) < 2 {
		return "", "", false
	}
	at := strings.Index(key[1:], "@") + 1
	if at <= 0 {
		return "", "", false
	}
	name, location := key[:at], key[at+1:]
	if !packageName.MatchString(name) || (!strings.HasPrefix(location, "https://") && !strings.HasPrefix(location, "http://")) || safeurl.Clean(location) == "" {
		return "", "", false
	}
	return name, location, true
}

func appendEdge(doc *model.Document, evidence model.Evidence, from, to, kind, condition string) {
	doc.Edges = append(doc.Edges, model.Edge{From: from, To: to, Kind: kind, Condition: condition, Evidence: evidence})
	if condition != "" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: to})
	}
}

func join(parts ...string) string {
	var nonempty []string
	for _, part := range parts {
		if part != "" {
			nonempty = append(nonempty, part)
		}
	}
	return strings.Join(nonempty, " && ")
}
