package python

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

type dependency struct {
	Specifier string   `toml:"specifier"`
	Name      string   `toml:"name"`
	Version   string   `toml:"version"`
	Marker    string   `toml:"marker"`
	Index     string   `toml:"index"`
	Source    uvSource `toml:"source"`
}

type uvSource struct {
	Registry  string `toml:"registry"`
	Git       string `toml:"git"`
	URL       string `toml:"url"`
	Editable  string `toml:"editable"`
	Virtual   string `toml:"virtual"`
	Directory string `toml:"directory"`
	Path      string `toml:"path"`
}

type artifact struct {
	URL    string            `toml:"url"`
	Path   string            `toml:"path"`
	Hash   string            `toml:"hash"`
	Hashes map[string]string `toml:"hashes"`
}

type uvPackage struct {
	Name              string                  `toml:"name"`
	Version           string                  `toml:"version"`
	Source            uvSource                `toml:"source"`
	Marker            string                  `toml:"marker"`
	ResolutionMarkers []string                `toml:"resolution-markers"`
	Dependencies      []dependency            `toml:"dependencies"`
	Optional          map[string][]dependency `toml:"optional-dependencies"`
	Groups            map[string][]dependency `toml:"dependency-groups"`
	Dev               map[string][]dependency `toml:"dev-dependencies"`
	Sdist             artifact                `toml:"sdist"`
	Wheels            []artifact              `toml:"wheels"`
}

type uvLock struct {
	Revision int `toml:"revision"`
	Manifest struct {
		Requirements []dependency `toml:"requirements"`
	} `toml:"manifest"`
	RequiresPython    string      `toml:"requires-python"`
	Version           int         `toml:"version"`
	ResolutionMarkers []string    `toml:"resolution-markers"`
	Packages          []uvPackage `toml:"package"`
}

type pyVCS struct {
	Type     string `toml:"type"`
	URL      string `toml:"url"`
	Path     string `toml:"path"`
	CommitID string `toml:"commit-id"`
}

type pyPackage struct {
	Name         string       `toml:"name"`
	Version      string       `toml:"version"`
	Marker       string       `toml:"marker"`
	Index        string       `toml:"index"`
	Dependencies []dependency `toml:"dependencies"`
	VCS          pyVCS        `toml:"vcs"`
	Directory    artifact     `toml:"directory"`
	Archive      artifact     `toml:"archive"`
	Sdist        artifact     `toml:"sdist"`
	Wheels       []artifact   `toml:"wheels"`
}

type pyLock struct {
	RequiresPython string      `toml:"requires-python"`
	LockVersion    string      `toml:"lock-version"`
	Environments   []string    `toml:"environments"`
	Packages       []pyPackage `toml:"packages"`
}

type node struct {
	ref, name, version, marker string
	source                     uvSource
	resolution                 string
	deps                       []dependency
	optional                   map[string][]dependency
	groups                     map[string][]dependency
	root                       bool
}

var normalizeSeparators = regexp.MustCompile(`[-_.]+`)
var commitID = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

func normalized(name string) string {
	return normalizeSeparators.ReplaceAllString(strings.ToLower(name), "-")
}

func purl(name, version string) string {
	return DistributionPURL(name, version)
}

// DistributionPURL formats Python ecosystem coordinates. It does not establish
// the index, VCS checkout, or archive that supplied an installed distribution.
func DistributionPURL(name, version string) string {
	if name == "" || version == "" {
		return ""
	}
	return "pkg:pypi/" + url.PathEscape(normalized(name)) + "@" + common.PURLVersion(version)
}

func defaultPyPIIndex(raw string) bool {
	clean := strings.TrimSuffix(safeurl.Clean(raw), "/")
	return clean == "https://pypi.org/simple" || clean == "https://pypi.python.org/simple"
}

// Each marker list describes alternative forks. Keep the disjunction grouped
// when combining it with dependency and package conditions; do not select a host.
func resolutionCondition(label string, markers []string) string {
	if len(markers) == 0 {
		return ""
	}
	return label + "=(" + strings.Join(markers, " || ") + ")"
}

// IsUVLockName recognizes project and Python script locks. Reserve Gemfile.*
// variants for Bundler, which also accepts dotted names.
func IsUVLockName(name string) bool {
	return name == "uv.lock" || !strings.HasPrefix(name, "Gemfile.") &&
		(strings.HasSuffix(name, ".py.lock") || strings.HasSuffix(name, ".pyw.lock"))
}

// Finalize sorts edges by endpoints, kind, condition and evidence pointer.
// Within each lock these fields group identical declarations. Compare the
// full edge so distinct evidence and conditional branches always survive.
func finalizeLock(doc *model.Document) {
	common.Finalize(doc)
	doc.Edges = slices.Compact(doc.Edges)
	doc.Coverage.Edges = len(doc.Edges)
}

func CollectUV(file, project string) (model.Document, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return model.Document{}, err
	}
	var lock uvLock
	if err := toml.Unmarshal(data, &lock); err != nil {
		return model.Document{}, fmt.Errorf("invalid uv.lock: %w", err)
	}
	base := filepath.Base(file)
	script := IsUVLockName(base) && base != "uv.lock"
	// uv omits both the manifest and package tables for a dependency-free script.
	emptyScript := script && lock.Revision > 0 && lock.RequiresPython != "" && len(lock.Manifest.Requirements) == 0
	if lock.Version != 1 || len(lock.Packages) == 0 && !emptyScript {
		return model.Document{}, fmt.Errorf("unsupported uv.lock version or empty package list")
	}
	doc := common.NewDocument(file, project, "uv", data)
	lockEvidence := common.NewEvidenceSource(file, "uv-lock", data)
	doc.InputSnapshots = []model.InputSnapshot{lockEvidence.Snapshot("uv-lock-file")}
	if value := lock.RequiresPython; value != "" {
		ev := lockEvidence.At("/requires-python")
		if script {
			common.RecordScopedRuntime(&doc, "python", value, "compatibility", "", strings.TrimSuffix(file, ".lock"), ev)
		} else {
			common.RecordRuntime(&doc, "python", value, "compatibility", "", ev)
		}
	}
	globalCondition := ""
	if len(lock.ResolutionMarkers) > 0 {
		globalCondition = resolutionCondition("resolution", lock.ResolutionMarkers)
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: "resolution markers"})
	}
	nodes := make([]node, 0, len(lock.Packages))
	for i, pkg := range lock.Packages {
		if pkg.Name == "" {
			return model.Document{}, fmt.Errorf("uv.lock package %d has no name", i)
		}
		root := !script && (pkg.Source.Editable == "." || pkg.Source.Virtual == ".")
		ref := "uv:" + common.ID(fmt.Sprintf("%d|%s|%s", i, pkg.Name, pkg.Version))
		if root {
			ref = "uv-main:" + common.ID(fmt.Sprintf("%d|%s|%s", i, pkg.Name, pkg.Version))
		}
		groups := map[string][]dependency{}
		for name, deps := range pkg.Groups {
			groups[name] = append(groups[name], deps...)
		}
		for name, deps := range pkg.Dev {
			groups[name] = append(groups[name], deps...)
		}
		resolution := resolutionCondition("resolution-package", pkg.ResolutionMarkers)
		if resolution != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: pkg.Name})
		}
		nodes = append(nodes, node{ref: ref, name: normalized(pkg.Name), version: pkg.Version, marker: pkg.Marker, resolution: resolution, source: pkg.Source, deps: pkg.Dependencies, optional: pkg.Optional, groups: groups, root: root})
		ev := lockEvidence.At(fmt.Sprintf("/package/%d", i))
		if root {
			doc.Components = append(doc.Components, model.Component{ID: ref, Kind: "application", Name: pkg.Name, Version: pkg.Version, Context: resolution, Evidence: []model.Evidence{ev}})
			doc.Edges = append(doc.Edges, model.Edge{From: "root", To: ref, Kind: "project", Condition: strings.Join(nonempty(pkg.Marker, resolution), " && "), Evidence: ev})
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", LocalPath: ".", Status: "declared", Evidence: ev})
			continue
		}
		component := model.Component{ID: ref, Kind: "package", Name: pkg.Name, Version: pkg.Version, Context: resolution, Evidence: []model.Evidence{ev}}
		if defaultPyPIIndex(pkg.Source.Registry) {
			component.PURL = purl(pkg.Name, pkg.Version)
		}
		if pkg.Sdist.URL == "" && len(pkg.Wheels) == 1 {
			component.Hashes = artifactHashes(pkg.Wheels[0])
		}
		if len(pkg.Wheels) == 0 && pkg.Sdist.URL != "" {
			component.Hashes = artifactHashes(pkg.Sdist)
		}
		doc.Components = append(doc.Components, component)
		switch {
		case pkg.Source.Registry != "":
			addURLOrigin(&doc, ref, "declared_registry", pkg.Source.Registry, "", ev, pkg.Name)
		case pkg.Source.Git != "":
			clean, revision := gitURL(pkg.Source.Git)
			addOrigin(&doc, ref, "vcs", clean, revision, ev, pkg.Name, pkg.Source.Git != "")
		case pkg.Source.URL != "":
			addURLOrigin(&doc, ref, "download_url", pkg.Source.URL, "", ev, pkg.Name)
		case pkg.Source.Directory != "" || pkg.Source.Path != "" || pkg.Source.Editable != "" || pkg.Source.Virtual != "":
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", Status: "declared", Evidence: ev})
		default:
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: pkg.Name})
		}
		if pkg.Marker != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: pkg.Name})
		}
	}
	// A script has a synthetic root. Without requirements, a nonempty lock
	// cannot establish direct dependencies, so retain the coverage warning.
	if script && (len(lock.Manifest.Requirements) > 0 || len(nodes) == 0) {
		nodes = append(nodes, node{ref: "root", root: true, deps: lock.Manifest.Requirements})
	}
	addGraph(&doc, nodes, lockEvidence, "uv-lock", globalCondition)
	if !script {
		collectProjectDevelopment(&doc, file)
	}
	finalizeLock(&doc)
	return doc, nil
}

func CollectPylock(file, project string) (model.Document, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return model.Document{}, err
	}
	var lock pyLock
	if err := toml.Unmarshal(data, &lock); err != nil {
		return model.Document{}, fmt.Errorf("invalid pylock.toml: %w", err)
	}
	if lock.LockVersion != "1.0" {
		return model.Document{}, fmt.Errorf("unsupported pylock.toml version %q", lock.LockVersion)
	}
	doc := common.NewDocument(file, project, "pylock", data)
	if value := lock.RequiresPython; value != "" {
		common.RecordRuntime(&doc, "python", value, "compatibility", "", common.Evidence(file, "pylock-lock", "/requires-python", data))
	}
	globalCondition := ""
	if len(lock.Environments) > 0 {
		globalCondition = "environment=" + strings.Join(lock.Environments, " || ")
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: "environments"})
	}
	nodes := make([]node, 0, len(lock.Packages))
	for i, pkg := range lock.Packages {
		if pkg.Name == "" {
			return model.Document{}, fmt.Errorf("pylock.toml package %d has no name", i)
		}
		root := pkg.Directory.Path == "."
		ref := "pylock:" + common.ID(fmt.Sprintf("%d|%s|%s", i, pkg.Name, pkg.Version))
		if root {
			ref = "root"
		}
		nodes = append(nodes, node{ref: ref, name: normalized(pkg.Name), version: pkg.Version, marker: pkg.Marker, source: uvSource{Registry: pkg.Index}, deps: pkg.Dependencies, root: root})
		if root {
			continue
		}
		ev := common.Evidence(file, "pylock", fmt.Sprintf("/packages/%d", i), data)
		component := model.Component{ID: ref, Kind: "package", Name: pkg.Name, Version: pkg.Version, Evidence: []model.Evidence{ev}}
		if defaultPyPIIndex(pkg.Index) {
			component.PURL = purl(pkg.Name, pkg.Version)
		}
		if pkg.Archive.URL != "" {
			component.Hashes = artifactHashes(pkg.Archive)
		}
		if pkg.Sdist.URL != "" && len(pkg.Wheels) == 0 {
			component.Hashes = artifactHashes(pkg.Sdist)
		}
		if pkg.Sdist.URL == "" && len(pkg.Wheels) == 1 {
			component.Hashes = artifactHashes(pkg.Wheels[0])
		}
		doc.Components = append(doc.Components, component)
		switch {
		case pkg.VCS.URL != "":
			revision := pkg.VCS.CommitID
			if !commitID.MatchString(revision) {
				revision = ""
			}
			before := len(doc.Origins)
			addURLOrigin(&doc, ref, "vcs", pkg.VCS.URL, revision, ev, pkg.Name)
			if len(doc.Origins) > before {
				doc.Origins[len(doc.Origins)-1].VCSType = pkg.VCS.Type
			}
		case pkg.VCS.Path != "" || pkg.Directory.Path != "":
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", Status: "declared", Evidence: ev})
		case pkg.Archive.URL != "":
			addURLOrigin(&doc, ref, "download_url", pkg.Archive.URL, "", ev, pkg.Name)
		case pkg.Archive.Path != "":
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", Status: "declared", Evidence: ev})
		case pkg.Index != "":
			addURLOrigin(&doc, ref, "declared_registry", pkg.Index, "", ev, pkg.Name)
		default:
			artifacts := append([]artifact{}, pkg.Wheels...)
			if pkg.Sdist.URL != "" || pkg.Sdist.Path != "" {
				artifacts = append(artifacts, pkg.Sdist)
			}
			if len(artifacts) == 0 {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: pkg.Name})
			}
			if len(artifacts) > 1 {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_source", Name: pkg.Name})
			}
			for _, a := range artifacts {
				if a.URL != "" {
					addURLOrigin(&doc, ref, "download_url", a.URL, "", ev, pkg.Name)
				} else if a.Path != "" {
					doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "local", Status: "declared", Evidence: ev})
				}
			}
		}
		if pkg.Marker != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: pkg.Name})
		}
	}
	addGraph(&doc, nodes, common.NewEvidenceSource(file, "pylock", data), "pylock", globalCondition)
	collectProjectDevelopment(&doc, file)
	common.Finalize(&doc)
	return doc, nil
}

func gitURL(raw string) (string, string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ""
	}
	revision := u.Fragment
	if !commitID.MatchString(revision) {
		revision = ""
	}
	return safeurl.Clean(raw), revision
}

func addURLOrigin(doc *model.Document, ref, kind, raw, revision string, ev model.Evidence, name string) {
	addOrigin(doc, ref, kind, safeurl.Clean(raw), revision, ev, name, raw != "")
}

func addOrigin(doc *model.Document, ref, kind, clean, revision string, ev model.Evidence, name string, present bool) {
	if clean == "" {
		code := "missing_source"
		if present {
			code = "unsafe_or_invalid_source"
		}
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: name})
		return
	}
	doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: kind, SafeURL: clean, Revision: revision, Status: "declared", Evidence: ev})
}

func artifactHashes(a artifact) []model.Hash {
	if strings.HasPrefix(a.Hash, "sha256:") {
		return common.HexSHA256(strings.TrimPrefix(a.Hash, "sha256:"))
	}
	return common.HexSHA256(a.Hashes["sha256"])
}

func addGraph(doc *model.Document, nodes []node, lockEvidence common.EvidenceSource, collector, globalCondition string) {
	byName := map[string][]node{}
	rootCount := 0
	for _, n := range nodes {
		if n.root {
			rootCount++
		}
		// Editable projects can be dependency targets too, including a
		// dependency that points back to the application through an extra.
		// Keep source/version disambiguation for local and registry records.
		if n.name != "" {
			byName[n.name] = append(byName[n.name], n)
		}
	}
	if rootCount == 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_direct_dependencies"})
	}
	if rootCount > 1 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_dependency", Name: "project roots"})
	}
	for _, n := range nodes {
		scriptRoot := n.ref == "root" && collector == "uv-lock"
		add := func(deps []dependency, category string) {
			for i, dep := range deps {
				name := normalized(dep.Name)
				candidates := byName[name]
				filtered := make([]node, 0, len(candidates))
				for _, c := range candidates {
					if scriptRoot && dep.Specifier != "" {
						// Only eliminate candidates for decidable numeric release clauses.
						// Keep unknown versions in play so a fork cannot win by default.
						if matched, known := poetryConstraintMatch(dep.Specifier, c.version); known && !matched {
							continue
						}
					}
					if dep.Version != "" && dep.Version != c.version {
						continue
					}
					if dep.Index != "" && dep.Index != c.source.Registry {
						continue
					}
					// Source kind is part of the selector. Editable and directory
					// records can share a literal path.
					if dep.Source != (uvSource{}) && dep.Source != c.source {
						continue
					}
					filtered = append(filtered, c)
				}
				if len(filtered) > 1 && n.marker != "" {
					matching := []node{}
					for _, c := range filtered {
						if c.marker == n.marker {
							matching = append(matching, c)
						}
					}
					if len(matching) == 1 {
						filtered = matching
					}
				}
				if len(filtered) != 1 {
					code := "unresolved_dependency"
					if len(filtered) > 1 {
						code = "ambiguous_dependency"
					}
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: dep.Name})
					continue
				}
				condition := strings.Join(nonempty(globalCondition, n.marker, n.resolution, dep.Marker, filtered[0].marker, filtered[0].resolution, category), " && ")
				if condition != "" {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: dep.Name})
				}
				pointer := "/packages/dependencies/" + dep.Name
				if scriptRoot {
					pointer = fmt.Sprintf("/manifest/requirements/%d", i)
				}
				ev := lockEvidence.At(pointer)
				kind := "depends_on"
				if n.root {
					kind = "direct"
				}
				doc.Edges = append(doc.Edges, model.Edge{From: n.ref, To: filtered[0].ref, Kind: kind, Condition: condition, Evidence: ev})
			}
		}
		add(n.deps, "")
		for extra, deps := range n.optional {
			add(deps, "extra="+extra)
		}
		for group, deps := range n.groups {
			add(deps, "group="+group)
		}
	}
}

func nonempty(values ...string) []string {
	out := []string{}
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}
