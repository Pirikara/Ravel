package oci

import (
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/rubyversion"
)

const (
	maxRubyDependenciesPerSpec = 128
	maxRubyDependenciesImage   = 50000
)

var rubyRuntimeDependencyCall = regexp.MustCompile(`^s\.(?:add_runtime_dependency|add_dependency)\(%q<([A-Za-z0-9][A-Za-z0-9_.-]{0,127})>\.freeze, \[(.*)\]\)$`)
var rubyRequirementLiteral = regexp.MustCompile(`^"((?:>=|<=|~>|!=|=|>|<) [0-9]+(?:\.[0-9A-Za-z]+)*)"(?:\.freeze)?$`)

type rubyInstalledRecord struct {
	component    model.Component
	metadata     []byte
	metadataPath string
}

type rubyInstalledDependency struct {
	name         string
	requirements []string
	line         int
}

// linkInstalledRubyDependencies observes declarative runtime dependency calls
// in generated gemspecs. It does not evaluate Ruby or assume a GEM_PATH across
// ordinary gem homes. A verified CRuby runtime exposes its matching default
// gems when the source gem home has no installed candidate. Installed versions
// may differ from activated versions.
func linkInstalledRubyDependencies(doc *model.Document, records []rubyInstalledRecord, runtimes map[string]rubyRuntimeState, config rubyPlatformConfigState) {
	byHomeName := map[string][]model.Component{}
	byDefaultName := map[string][]model.Component{}
	defaultHome := rubyDefaultGemHome(runtimes)
	for _, record := range records {
		home := rubyGemHome(record.metadataPath)
		key := home + "\x00" + record.component.Name
		byHomeName[key] = append(byHomeName[key], record.component)
		if defaultHome != "" && home == defaultHome && strings.HasPrefix(record.metadataPath, defaultHome+"/specifications/default/") {
			byDefaultName[record.component.Name] = append(byDefaultName[record.component.Name], record.component)
		}
	}
	dependenciesSeen := 0
	platformEvidenceLinked := map[string]bool{}
	for _, record := range records {
		dependencies, issues, calls := parseRubyRuntimeDependencies(record)
		dependenciesSeen += calls
		if dependenciesSeen > maxRubyDependenciesImage {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_dependency_scan_limited"})
			return
		}
		doc.Coverage.Issues = append(doc.Coverage.Issues, issues...)
		byName := map[string]int{}
		for _, dependency := range dependencies {
			byName[dependency.name]++
		}
		for _, dependency := range dependencies {
			if byName[dependency.name] != 1 {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_dependency_ambiguous", Name: dependency.name, Scope: record.component.Name, Line: dependency.line})
				continue
			}
			home := rubyGemHome(record.metadataPath)
			key := home + "\x00" + dependency.name
			candidates := byHomeName[key]
			if len(candidates) == 0 && defaultHome != "" && home != defaultHome {
				candidates = byDefaultName[dependency.name]
			}
			if len(candidates) == 0 {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_dependency_unresolved", Name: dependency.name, Scope: record.component.Name, Line: dependency.line})
				continue
			}
			var matches []model.Component
			uncertain := false
			for _, candidate := range candidates {
				if _, platformContext, found := strings.Cut(candidate.Context, ";gem_platform="); found {
					gemPlatform, _, _ := strings.Cut(platformContext, ";")
					compatible, known := rubyLinuxGemPlatformMatches(gemPlatform, config.platform)
					if !known {
						uncertain = true
						continue
					}
					if !compatible {
						continue
					}
				}
				match, known := rubyRequirementsMatch(candidate.Version, dependency.requirements)
				if !known {
					uncertain = true
				} else if match {
					matches = append(matches, candidate)
				}
			}
			if uncertain {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_dependency_constraint_unverified", Name: dependency.name, Scope: record.component.Name, Line: dependency.line})
				continue
			}
			if len(matches) == 0 || len(matches) == 1 && matches[0].ID == record.component.ID {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_dependency_unresolved", Name: dependency.name, Scope: record.component.Name, Line: dependency.line})
				continue
			}
			if len(matches) != 1 {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_dependency_ambiguous", Name: dependency.name, Scope: record.component.Name, Line: dependency.line})
				continue
			}
			evidence := record.component.Evidence[0]
			evidence.Line = dependency.line
			evidence.Pointer = "Gem::Specification/runtime-dependency/" + dependency.name
			doc.Edges = append(doc.Edges, model.Edge{From: record.component.ID, To: matches[0].ID, Kind: "depends_on", Evidence: evidence})
			if strings.Contains(matches[0].Context, ";gem_platform=") && config.evidence.Collector != "" && !platformEvidenceLinked[matches[0].ID] {
				for i := range doc.Components {
					if doc.Components[i].ID == matches[0].ID {
						doc.Components[i].Evidence = append(doc.Components[i].Evidence, config.evidence)
						break
					}
				}
				platformEvidenceLinked[matches[0].ID] = true
			}
		}
	}
}

// Default gem specifications are visible to the matching CRuby installation
// even when GEM_HOME names another directory. Require one verified runtime to
// avoid joining gem homes from unrelated Ruby installations.
func rubyDefaultGemHome(runtimes map[string]rubyRuntimeState) string {
	if len(runtimes) != 1 {
		return ""
	}
	for _, state := range runtimes {
		if state.status != "" || len(state.document.Components) != 1 || state.document.Components[0].Name != "ruby" {
			return ""
		}
		parts := strings.Split(state.document.Components[0].Version, ".")
		if len(parts) != 3 {
			return ""
		}
		return "usr/local/lib/ruby/gems/" + parts[0] + "." + parts[1] + ".0"
	}
	return ""
}

func rubyGemHome(filename string) string {
	home, _, _ := strings.Cut(filename, "/specifications/")
	return home
}

var rubyGeneratedField = regexp.MustCompile(`^s\.[a-z_]+[ \t]*=[ \t]*[^=]`)

// RubyGems used to emit two untyped fallback lists for clients without
// separate runtime and development APIs. Recognize only exact repetitions
// of the typed calls. Never interpret an arbitrary Ruby conditional.
func rubyCompatibilityBlock(lines []string, guard int) (int, int, bool) {
	// Only accept an outermost constructor with ordinary generated fields
	// before the guard. A surrounding condition could suppress the entire spec.
	constructor := false
	for _, raw := range lines[:guard] {
		line := strings.TrimSpace(raw)
		switch {
		case line == "", strings.HasPrefix(line, "#"):
		case !constructor && line == "Gem::Specification.new do |s|":
			constructor = true
		case constructor && rubyGeneratedField.MatchString(line):
		default:
			return 0, 0, false
		}
	}
	if !constructor {
		return 0, 0, false
	}
	i := guard + 1
	take := func(want string) bool {
		for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
			i++
		}
		if i == len(lines) || strings.TrimSpace(lines[i]) != want {
			return false
		}
		i++
		return true
	}
	if !take("s.specification_version = 4") || !take("if Gem::Version.new(Gem::VERSION) >= Gem::Version.new('1.2.0') then") {
		return 0, 0, false
	}
	var fallback []string
	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		method, args, found := strings.Cut(line, "(")
		if !found || (method != "s.add_runtime_dependency" && method != "s.add_development_dependency") {
			break
		}
		if len(fallback) >= maxRubyDependenciesPerSpec {
			return 0, 0, false
		}
		fallback = append(fallback, "s.add_dependency("+args)
		i++
	}
	first := i
	for range 2 {
		if !take("else") {
			return 0, 0, false
		}
		for _, call := range fallback {
			if !take(call) {
				return 0, 0, false
			}
		}
		if !take("end") {
			return 0, 0, false
		}
	}
	last := i
	// The constructor also needs a closing end.
	if !take("end") {
		return 0, 0, false
	}
	for _, raw := range lines[i:] {
		if line := strings.TrimSpace(raw); line != "" && !strings.HasPrefix(line, "#") {
			return 0, 0, false
		}
	}
	return first, last, true
}

func parseRubyRuntimeDependencies(record rubyInstalledRecord) ([]rubyInstalledDependency, []model.Issue, int) {
	var dependencies []rubyInstalledDependency
	var issues []model.Issue
	calls := 0
	lines := strings.Split(string(record.metadata), "\n")
	var fallbackStart, fallbackEnd int
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "if s.respond_to? :specification_version then" {
			start, end, ok := rubyCompatibilityBlock(lines, i)
			if !ok {
				return nil, []model.Issue{{Code: "ruby_installed_dependency_unparsed", Name: record.component.Name, Line: i + 1}}, calls
			}
			fallbackStart, fallbackEnd = start, end
		}
		if !strings.HasPrefix(trimmed, "s.add_runtime_dependency") && !strings.HasPrefix(trimmed, "s.add_dependency") {
			continue
		}
		if i >= fallbackStart && i < fallbackEnd {
			continue
		}
		calls++
		if calls > maxRubyDependenciesPerSpec {
			issues = append(issues, model.Issue{Code: "ruby_installed_dependency_scan_limited", Name: record.component.Name})
			break
		}
		match := rubyRuntimeDependencyCall.FindStringSubmatch(trimmed)
		if match == nil {
			issues = append(issues, model.Issue{Code: "ruby_installed_dependency_unparsed", Name: record.component.Name, Line: i + 1})
			continue
		}
		dependency := rubyInstalledDependency{name: match[1], line: i + 1}
		if match[2] != "" {
			valid := true
			for _, raw := range strings.Split(match[2], ", ") {
				constraint := rubyRequirementLiteral.FindStringSubmatch(raw)
				// Unfrozen strings are supported in the verified typed branch.
				if constraint == nil || (i >= fallbackStart && !strings.HasSuffix(raw, ".freeze")) {
					valid = false
					break
				}
				dependency.requirements = append(dependency.requirements, constraint[1])
			}
			if !valid {
				issues = append(issues, model.Issue{Code: "ruby_installed_dependency_unparsed", Name: record.component.Name, Line: i + 1})
				continue
			}
		}
		dependencies = append(dependencies, dependency)
	}
	return dependencies, issues, calls
}

func rubyRequirementsMatch(version string, requirements []string) (bool, bool) {
	return rubyversion.Match(version, requirements)
}
