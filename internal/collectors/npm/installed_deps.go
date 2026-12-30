package npm

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"deps.dev/util/semver"

	"github.com/Pirikara/Ravel/internal/model"
)

// InstalledRecord provides a verified package.json and its component for
// dependency linking within the final OCI filesystem.
type InstalledRecord struct {
	Component    model.Component
	Metadata     []byte
	MetadataPath string
}

var (
	installedNodeExactVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	installedNodeSafeRange    = regexp.MustCompile(`^[0-9*^~<>=][A-Za-z0-9^~<>=|.*+!_ -]*$`)
)

// LinkInstalledDependencies links declared package dependencies to observed
// manifests in the same node_modules tree. Aliases map final filesystem
// symlink locations to the physical package.json they reach. Blocked paths
// represent installed locations without a usable manifest and stop lookup.
// Unverified lookups and version ranges remain conditional.
func LinkInstalledDependencies(doc *model.Document, records []InstalledRecord, aliases map[string]string, blockedPaths []string) {
	byPath := make(map[string]*InstalledRecord, len(records)+len(aliases)+len(blockedPaths))
	for i := range records {
		byPath[records[i].MetadataPath] = &records[i]
	}
	for _, name := range blockedPaths {
		byPath[name] = nil
	}
	linkedManifests := make(map[string]bool, len(aliases))
	for alias, target := range aliases {
		if record, found := byPath[target]; found {
			byPath[alias] = record
			linkedManifests[target] = true
		}
	}
	pnpmModules := map[string]bool{}
	for name := range byPath {
		if prefix, _, found := strings.Cut("/"+name, "/node_modules/.pnpm/"); found {
			pnpmModules[strings.TrimPrefix(prefix+"/node_modules", "/")] = true
		}
	}
	seen := map[string]bool{}
	for _, record := range records {
		fields, err := decodeInstalledManifest(record.Metadata)
		if err != nil {
			continue // CollectInstalledPackage already validated the JSON.
		}
		optionalOverrides := map[string]bool{}
		optionalInvalid := false
		optionalRaw := bytes.TrimSpace(fields["optionalDependencies"])
		if len(optionalRaw) > 0 && !bytes.Equal(optionalRaw, []byte("null")) {
			values, err := decodeUniqueObject(optionalRaw)
			if err != nil {
				optionalInvalid = true
			} else {
				for name := range values {
					optionalOverrides[name] = true
				}
			}
		}
		for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
			if field == "dependencies" && optionalInvalid {
				continue
			}
			raw := bytes.TrimSpace(fields[field])
			if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
				continue
			}
			values, err := decodeUniqueObject(raw)
			if err != nil {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_dependency_manifest_invalid", Name: record.Component.Name, Scope: field})
				continue
			}
			dependencies := map[string]string{}
			valid := true
			for name, value := range values {
				var specifier string
				if json.Unmarshal(value, &specifier) != nil {
					valid = false
					break
				}
				dependencies[name] = specifier
			}
			if !valid {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_dependency_manifest_invalid", Name: record.Component.Name, Scope: field})
				continue
			}
			names := make([]string, 0, len(dependencies))
			for name := range dependencies {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if field == "dependencies" && optionalOverrides[name] {
					continue // npm gives optionalDependencies precedence.
				}
				if len(name) > 214 || !installedNodeName.MatchString(name) {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_dependency_manifest_invalid", Name: record.Component.Name, Scope: field})
					continue
				}
				target, location, direct := resolveInstalledNode(byPath, record.MetadataPath, name)
				if target == nil {
					code := "unresolved_dependency"
					if field != "dependencies" {
						code = "conditional_dependency_unresolved"
					}
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: name, Scope: record.Component.Name})
					continue
				}
				specifier := strings.TrimSpace(dependencies[name])
				exact := installedNodeExactVersion.MatchString(specifier)
				wildcard := specifier == "*" || specifier == ""
				versionRange := !exact && !wildcard && len(specifier) <= 128 && installedNodeSafeRange.MatchString(specifier)
				var rangeMatches, rangeKnown bool
				if versionRange {
					rangeMatches, rangeKnown = installedNodeRangeMatches(specifier, target.Component.Version)
				}
				satisfiedRange := rangeKnown && rangeMatches && plainInstalledRange(specifier, target.Component.Version)

				var conditions []string
				if field == "optionalDependencies" {
					conditions = append(conditions, "optional")
				} else if field == "peerDependencies" {
					conditions = append(conditions, "peer")
				}
				if !direct {
					satisfiedPin := exact && specifier == target.Component.Version && plainNodeVersion(specifier)
					satisfiedWildcard := specifier == "*" && plainNodeVersion(target.Component.Version)
					eligible := field == "dependencies" && location == target.MetadataPath &&
						target.Component.Name == name && (satisfiedPin || satisfiedRange || satisfiedWildcard)
					if !eligible || !inNpmAncestorTree(byPath, linkedManifests, pnpmModules, record.MetadataPath, location, name) {
						conditions = append(conditions, "resolution=ancestor_lookup")
						doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_resolution_unverified", Name: name, Scope: record.Component.Name})
					}
				}
				if target.Component.Name != name {
					conditions = append(conditions, "alias=unverified")
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_package_alias_unverified", Name: name, Scope: record.Component.Name})
				}
				switch {
				case exact:
					if specifier != target.Component.Version {
						doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "dependency_constraint_mismatch", Name: name, Scope: record.Component.Name})
						continue
					}
				case wildcard:
				case versionRange:
					if rangeKnown && !rangeMatches {
						doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "dependency_constraint_mismatch", Name: name, Scope: record.Component.Name})
						continue
					}
					// Ancestor candidates without a condition have already
					// passed the tree and version checks above.
					if !satisfiedRange || len(conditions) != 0 ||
						(direct && !physicalInstalledChild(record.MetadataPath, target, name)) {
						conditions = append(conditions, "constraint=("+specifier+")")
					}
					if !rangeKnown {
						doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "dependency_constraint_unverified", Name: name, Scope: record.Component.Name})
					}
				default:
					conditions = append(conditions, "specifier=unverified")
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_dependency_specifier_unverified", Name: name, Scope: record.Component.Name})
				}
				condition := strings.Join(conditions, " && ")
				key := record.Component.ID + "\x00" + target.Component.ID + "\x00" + field + "\x00" + condition
				if seen[key] {
					continue
				}
				seen[key] = true
				evidence := record.Component.Evidence[0]
				evidence.Pointer = "/" + field + "/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
				doc.Edges = append(doc.Edges, model.Edge{From: record.Component.ID, To: target.Component.ID, Kind: "depends_on", Condition: condition, Evidence: evidence})
			}
		}
	}
}

// A physical npm package sits immediately under its parent's node_modules,
// with an optional scope segment. Every containing package must be present
// and match its placement. A scope directory alone is not a package parent.
func inNpmAncestorTree(byPath map[string]*InstalledRecord, linkedManifests, pnpmModules map[string]bool, requester, target, name string) bool {
	matched := false
	for dir := path.Dir(requester); ; {
		packageName := path.Base(dir)
		modules := path.Dir(dir)
		if scope := path.Base(modules); strings.HasPrefix(scope, "@") {
			packageName = scope + "/" + packageName
			modules = path.Dir(modules)
		}
		if path.Base(modules) != "node_modules" {
			// Once above the top node_modules, do not consider external trees.
			return matched && !strings.Contains("/"+dir+"/", "/node_modules/")
		}
		// Node skips an extra lookup directory named node_modules. npm may
		// treat it as a package. Keep those trees and pnpm trees conditional.
		if path.Base(dir) == "node_modules" || pnpmModules[modules] {
			return false
		}
		manifest := dir + "/package.json"
		pkg := byPath[manifest]
		if pkg == nil || pkg.MetadataPath != manifest || pkg.Component.Name != packageName || linkedManifests[manifest] {
			return false
		}
		if target == path.Join(modules, name, "package.json") {
			matched = true
		}
		dir = path.Dir(modules)
	}
}

// Limit verified ranges to one plain major or a caret or tilde on a
// three-component version.
func plainInstalledRange(specifier, version string) bool {
	if strings.HasPrefix(specifier, "^") || strings.HasPrefix(specifier, "~") {
		return plainNodeVersion(specifier[1:]) && plainNodeVersion(version)
	}
	return plainNodeNumber(specifier) && plainNodeVersion(version)
}

// The resolver also reports some store, symlink and system lookups as direct.
func physicalInstalledChild(requester string, target *InstalledRecord, name string) bool {
	return strings.Contains("/"+requester, "/node_modules/") &&
		!IsPnpmStorePackagePath(requester) &&
		target.MetadataPath == path.Join(path.Dir(requester), "node_modules", name, "package.json")
}

// The range parser accepts spellings npm rejects, including leading zeros.
// Leave room for npm to increment a component for the exclusive upper bound.
func plainNodeVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if !plainNodeNumber(part) {
			return false
		}
	}
	return true
}

func plainNodeNumber(part string) bool {
	const maxSafeInteger = 1<<53 - 1
	n, err := strconv.ParseUint(part, 10, 53)
	return err == nil && n < maxSafeInteger && (len(part) < 2 || part[0] != '0')
}

// Keep unsupported ranges and non-semver package versions unverified.
// A closer installed package shadows ancestors even if its version conflicts.
func installedNodeRangeMatches(specifier, version string) (matches, known bool) {
	if !installedNodeExactVersion.MatchString(version) {
		return false, false
	}
	v, err := semver.NPM.Parse(version)
	if err != nil {
		return false, false
	}
	constraint, err := semver.NPM.ParseConstraint(specifier)
	if err != nil {
		return false, false
	}
	return constraint.MatchVersion(v), true
}

func resolveInstalledNode(byPath map[string]*InstalledRecord, metadataPath, name string) (*InstalledRecord, string, bool) {
	base := path.Dir(metadataPath)
	first := true
	pnpmDependencyPath := ""
	if IsPnpmStorePackagePath(metadataPath) {
		parts := strings.Split(metadataPath, "/")
		for i := 0; i+3 < len(parts); i++ {
			if parts[i] == "node_modules" && parts[i+1] == ".pnpm" && parts[i+3] == "node_modules" {
				pnpmDependencyPath = path.Join(path.Join(parts[:i+4]...), name, "package.json")
				break
			}
		}
	}
	for {
		if path.Base(base) != "node_modules" {
			candidate := path.Join(base, "node_modules", name, "package.json")
			if target, found := byPath[candidate]; found {
				// A nil entry blocks lookup at an occupied location.
				return target, candidate, first || candidate == pnpmDependencyPath
			}
		}
		if base == "." {
			break
		}
		base = path.Dir(base)
		first = false
	}
	if _, systemPackage := systemNodePackageName(metadataPath); systemPackage {
		candidate := path.Join("usr/share/nodejs", name, "package.json")
		if target, found := byPath[candidate]; found {
			return target, candidate, true
		}
	}
	return nil, "", false
}
