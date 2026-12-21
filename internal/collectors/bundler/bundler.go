package bundler

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

var specLine = regexp.MustCompile(`^ {4}([^ ()]+) \(([^()]+)\)$`)
var lockedRubyVersion = regexp.MustCompile(`^ruby ([0-9][0-9a-zA-Z.+_-]*)(?: \(([a-zA-Z][a-zA-Z0-9_-]*) ([0-9][0-9a-zA-Z.+_-]*)\))?$`)
var revisionPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
var artifactPlatform = regexp.MustCompile(`^(?:[A-Za-z0-9_]+-)?(?:aix|cygwin|darwin|freebsd|java|jruby|dalvik|dotnet|linux|mingw32|mingw|mswin32|mswin64|netbsdelf|openbsd|solaris|wasi|macruby)[0-9.]*(?:[-_][A-Za-z0-9_.]+)*$`)

type block struct {
	kind     string
	remotes  []remote
	revision string
}

type remote struct {
	value string
	line  int
}

type dependency struct {
	name       string
	line       int
	constraint string
}

type entry struct {
	component model.Component
	block     *block
	deps      []dependency
}

// Collect reads one Gemfile.lock without executing Bundler or contacting a registry.
func Collect(path, project string) (model.Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return model.Document{}, err
	}
	digest := sha256.Sum256(data)
	digestText := "sha256:" + hex.EncodeToString(digest[:])
	evidence := func(line int) model.Evidence {
		return model.Evidence{Collector: "bundler-lock", InputPath: path, InputDigest: digestText, Line: line, Method: "lockfile-analysis"}
	}
	doc := model.Document{
		Metadata:      model.AnalysisMetadata("bundler"),
		SchemaVersion: "0.1", Project: project, Source: path,
		Components: []model.Component{}, Edges: []model.Edge{}, Origins: []model.Origin{},
		Coverage: model.Coverage{Manager: "bundler", GraphState: "complete_for_scope", OriginState: "complete_for_scope", Issues: []model.Issue{}},
	}
	var entries []*entry
	var direct []dependency
	var platforms []string
	var current *block
	var owner *entry
	section := ""
	inSpecs := false
	blockNumber := 0
	occurrenceCount := map[string]int{}
	foundDirectSection := false
	foundSpecsSection := false
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 8*1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			section = strings.TrimSpace(line)
			owner = nil
			inSpecs = false
			current = nil
			if section == "DEPENDENCIES" {
				foundDirectSection = true
			}
			switch section {
			case "GEM", "GIT", "PATH", "PLUGIN SOURCE":
				blockNumber++
				current = &block{kind: section}
			}
			continue
		}
		if section == "RUBY VERSION" {
			if m := lockedRubyVersion.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				common.RecordRuntime(&doc, "ruby", m[1], "recorded", "", evidence(lineNumber))
				if m[2] != "" {
					common.RecordRuntime(&doc, m[2], m[3], "recorded", "ruby-engine", evidence(lineNumber))
				}
			}
			continue
		}
		if current != nil {
			if strings.HasPrefix(line, "  revision: ") {
				candidate := strings.TrimSpace(strings.TrimPrefix(line, "  revision: "))
				if revisionPattern.MatchString(candidate) {
					current.revision = candidate
				}
				continue
			}
			if strings.HasPrefix(line, "  remote: ") {
				current.remotes = append(current.remotes, remote{value: strings.TrimSpace(strings.TrimPrefix(line, "  remote: ")), line: lineNumber})
				continue
			}
			if line == "  specs:" {
				inSpecs = true
				foundSpecsSection = true
				continue
			}
			if !inSpecs {
				continue
			}
			if m := specLine.FindStringSubmatch(line); m != nil {
				name, version := m[1], m[2]
				key := fmt.Sprintf("%d:%s:%s", blockNumber, name, version)
				ordinal := occurrenceCount[key]
				occurrenceCount[key]++
				if ordinal > 0 {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "duplicate_spec", Name: name, Line: lineNumber})
				}
				seed := fmt.Sprintf("%s:%d", key, ordinal)
				idHash := sha256.Sum256([]byte(seed))
				id := "gem:" + hex.EncodeToString(idHash[:12])
				purl := gemPURL(name, version, "")
				owner = &entry{component: model.Component{
					ID: id, Kind: "package", Name: name, Version: version, PURL: purl,
					Evidence: []model.Evidence{evidence(lineNumber)},
				}, block: current, deps: []dependency{}}
				entries = append(entries, owner)
				continue
			}
			if strings.HasPrefix(line, "      ") && !strings.HasPrefix(line, "       ") && owner != nil {
				parts := strings.Fields(strings.TrimSpace(line))
				if len(parts) > 0 {
					owner.deps = append(owner.deps, parseDependency(line, lineNumber))
				}
			}
			continue
		}
		if section == "DEPENDENCIES" && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			parts := strings.Fields(strings.TrimSpace(line))
			if len(parts) > 0 {
				direct = append(direct, parseDependency(line, lineNumber))
			}
		}
		if section == "PLATFORMS" && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			if target := strings.TrimSpace(line); target != "" {
				platforms = append(platforms, target)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return model.Document{}, err
	}
	if len(entries) == 0 && (!foundSpecsSection || !foundDirectSection || len(direct) != 0) {
		return model.Document{}, fmt.Errorf("no Bundler packages found in %s", filepath.Base(path))
	}
	doc.Coverage.Platforms = platforms
	for _, item := range entries {
		// The spec record encodes version-platform independently of the host
		// PLATFORMS section. For recognizable artifact suffixes, the first
		// hyphen separates the version. Preserve legacy prerelease strings
		// whose suffix is not a platform instead of inventing a platform.
		version, platform, present := strings.Cut(item.component.Version, "-")
		if present && version != "" && artifactPlatform.MatchString(platform) {
			item.component.Version = version
			item.component.Platform = platform
			item.component.PURL = gemPURL(item.component.Name, version, platform)
		}
	}
	byName := map[string][]*entry{}
	for _, item := range entries {
		if item.block.kind != "GEM" || len(item.block.remotes) != 1 || !defaultRubyGemsRemote(item.block.remotes[0].value) {
			item.component.PURL = ""
		}
		doc.Components = append(doc.Components, item.component)
		byName[item.component.Name] = append(byName[item.component.Name], item)
		if len(item.block.remotes) > 1 {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_source", Name: item.component.Name, Line: item.component.Evidence[0].Line})
			continue
		}
		if len(item.block.remotes) == 0 {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: item.component.Name, Line: item.component.Evidence[0].Line})
			continue
		}
		r := item.block.remotes[0]
		origin := model.Origin{Occurrence: item.component.ID, Evidence: evidence(r.line), Status: "declared", Revision: item.block.revision}
		switch item.block.kind {
		case "GEM":
			origin.Kind = "declared_registry"
			origin.SafeURL = safeurl.Clean(r.value)
		case "GIT":
			origin.Kind = "vcs"
			origin.VCSType = "git"
			origin.SafeURL = safeurl.Clean(r.value)
		case "PATH":
			origin.Kind = "local"
			if !filepath.IsAbs(r.value) {
				origin.LocalPath = filepath.Clean(r.value)
			}
		default:
			origin.Kind = "configured_repository"
			origin.SafeURL = safeurl.Clean(r.value)
		}
		if origin.Kind != "local" && origin.SafeURL == "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_source", Name: item.component.Name, Line: r.line})
			continue
		}
		doc.Origins = append(doc.Origins, origin)
	}
	targets := lockedTargets(platforms)
	seen := map[string]bool{}
	link := func(owner *entry, dep dependency) {
		report := func(code string) {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: dep.name, Line: dep.line})
		}
		from, kind := "root", "direct"
		if owner != nil {
			from, kind = owner.component.ID, "depends_on"
		}
		add := func(to *entry, active []string) {
			key := from + "\x00" + to.component.ID + "\x00" + kind
			if seen[key] {
				return
			}
			seen[key] = true
			edge := model.Edge{From: from, To: to.component.ID, Kind: kind, Evidence: evidence(dep.line)}
			if len(targets) > 1 {
				edge.Condition = "platform=" + strings.Join(active, ",")
			}
			doc.Edges = append(doc.Edges, edge)
		}
		matches := byName[dep.name]
		if len(matches) == 0 {
			report("unresolved_dependency")
			return
		}
		var filtered []*entry
		verified := true
		for _, candidate := range matches {
			if compatible, checked := literalGemConstraintMatch(dep.constraint, candidate.component.Version); compatible {
				filtered = append(filtered, candidate)
				verified = verified && checked
			}
		}
		if len(filtered) == 0 {
			report("dependency_constraint_mismatch")
			return
		}
		if !verified {
			report("dependency_constraint_unverified")
		}
		if len(targets) == 0 {
			if len(filtered) == 1 {
				add(filtered[0], nil)
			} else {
				report("ambiguous_dependency")
			}
			return
		}
		// Most links join two generic Ruby releases on every target.
		if len(filtered) == 1 && filtered[0].component.Platform == "" &&
			(owner == nil || owner.component.Platform == "" && len(byName[owner.component.Name]) == 1) {
			add(filtered[0], targets)
			return
		}
		active, ok := matchingTargets(owner, filtered, byName, targets)
		if !ok {
			report("ambiguous_dependency")
		} else if len(active) == 0 {
			report("unresolved_dependency")
		}
		for _, child := range filtered {
			if len(active[child]) > 0 {
				add(child, active[child])
			}
		}
	}
	for _, item := range entries {
		for _, dep := range item.deps {
			link(item, dep)
		}
	}
	for _, dep := range direct {
		link(nil, dep)
	}
	if len(targets) > 1 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "multiple_platforms"})
	}
	if !foundDirectSection {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_direct_dependencies"})
	}
	for _, issue := range doc.Coverage.Issues {
		switch issue.Code {
		case "dependency_constraint_mismatch", "dependency_constraint_unverified", "unresolved_dependency", "ambiguous_dependency", "missing_direct_dependencies", "duplicate_spec", "multiple_platforms":
			doc.Coverage.GraphState = "partial"
		default:
			doc.Coverage.OriginState = "partial"
		}
	}
	common.Finalize(&doc)
	return doc, nil
}

func defaultRubyGemsRemote(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && strings.EqualFold(u.Hostname(), "rubygems.org") && (u.Port() == "" || u.Port() == "443") && (u.Path == "" || u.Path == "/")
}

func gemPURL(name, version, platform string) string {
	purl := "pkg:gem/" + url.PathEscape(name) + "@" + common.PURLVersion(version)
	if platform != "" {
		purl += "?platform=" + url.QueryEscape(platform)
	}
	return purl
}
