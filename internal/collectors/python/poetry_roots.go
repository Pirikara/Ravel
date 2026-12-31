package python

import (
	"regexp"
	"slices"
	"strings"
)

type poetryGitSelector struct {
	url, reference, subdirectory string
	declared, revision           bool
}

var poetrySCPLocator = regexp.MustCompile(`^((?:[A-Za-z0-9._+-]+@)?[A-Za-z0-9._-]+):/?([^:/?#\s]+/[^?#\s]+)$`)

// Poetry serializes these manifest spellings as ordinary Git URLs. Keep
// the user, port and path as evidence when comparing with the lock record.
func poetryGitURL(raw string) string {
	raw = strings.TrimPrefix(raw, "git+")
	if match := poetrySCPLocator.FindStringSubmatch(raw); match != nil {
		return "ssh://" + match[1] + "/" + match[2]
	}
	return raw
}

func poetryGitSpec(spec any) poetryGitSelector {
	fields, _ := spec.(map[string]any)
	raw, declared := fields["git"]
	if !declared {
		return poetryGitSelector{}
	}
	unresolved := poetryGitSelector{declared: true}
	url, ok := raw.(string)
	if !ok || url == "" {
		return unresolved
	}
	result := poetryGitSelector{declared: true, url: poetryGitURL(url)}
	for _, key := range []string{"branch", "tag", "rev"} {
		if raw, present := fields[key]; present {
			ref, ok := raw.(string)
			if !ok || ref == "" || result.reference != "" {
				return unresolved
			}
			result.reference = ref
			result.revision = key == "rev"
		}
	}
	if raw, present := fields["subdirectory"]; present {
		dir, ok := raw.(string)
		if !ok {
			return unresolved
		}
		result.subdirectory = dir
	}
	return result
}

func (git poetryGitSelector) matches(pkg poetryPackage) bool {
	source := pkg.Source
	if git.url == "" || source.Type != "git" || git.url != poetryGitURL(source.URL) || git.subdirectory != source.Subdirectory {
		return false
	}
	return git.reference == "" || git.reference == source.Reference ||
		git.revision && commitID.MatchString(git.reference) && strings.EqualFold(git.reference, source.ResolvedReference)
}

func visitPoetryGroups(groups map[string]poetryGroup, add func(string, string, any, string), issue func(string, string)) {
	byName := map[string]string{}
	for _, name := range sortedProjectKeys(groups) {
		key := normalized(name)
		if _, exists := byName[key]; exists {
			byName[key] = ""
			issue("python_manifest_group_ambiguous", key)
		} else {
			byName[key] = name
		}
	}
	pointer := strings.NewReplacer("~", "~0", "/", "~1")
	budget := maxProjectRequirements
	var visit func(string, string, []string)
	visit = func(name, condition string, path []string) {
		if budget <= 0 {
			issue("python_manifest_requirements_limited", name)
			return
		}
		budget--
		if slices.Contains(path, name) || len(path) >= 64 {
			issue("python_manifest_group_unresolved", name)
			return
		}
		group := groups[name]
		for _, dep := range sortedProjectKeys(group.Dependencies) {
			for _, spec := range poetryVariants(group.Dependencies[dep]) {
				if budget <= 0 {
					issue("python_manifest_requirements_limited", name)
					return
				}
				budget--
				add(dep, poetryEdgeCondition(condition, poetryDependencyCondition(spec)), spec,
					"/tool/poetry/group/"+pointer.Replace(name)+"/dependencies/"+pointer.Replace(dep))
			}
		}
		for _, include := range group.IncludeGroups {
			if budget <= 0 {
				issue("python_manifest_requirements_limited", name)
				return
			}
			if target := byName[normalized(include)]; target != "" {
				visit(target, condition, append(path, name))
			} else {
				budget--
				issue("python_manifest_group_unresolved", include)
			}
		}
	}
	for _, name := range sortedProjectKeys(groups) {
		key := normalized(name)
		if byName[key] != "" {
			visit(name, "group="+key, nil)
		}
	}
}
