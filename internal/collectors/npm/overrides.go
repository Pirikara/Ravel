package npm

import (
	"encoding/json"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// A global rule has an empty parent. A named parent matches the requester,
// never the physical directory containing a hoisted dependency.
type overrideKey struct{ parent, name string }
type npmOverride struct {
	spec     string
	evidence model.Evidence
}

type npmOverrides struct {
	rules  map[overrideKey]npmOverride
	scoped map[string]bool
}

// Represent only unqualified keys and their immediate named children. A
// version-qualified rule can narrow a broader one. Suppress affected rules
// independent of object order rather than widening their scope.
func rootOverrides(doc *model.Document, raw json.RawMessage, root lockPackage, source common.EvidenceSource) npmOverrides {
	if len(raw) == 0 {
		return npmOverrides{}
	}
	unsupported := func(name string) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsupported_lock_feature", Name: name})
	}
	var rules map[string]any
	if json.Unmarshal(raw, &rules) != nil || rules == nil {
		unsupported("overrides")
		return npmOverrides{}
	}
	out := npmOverrides{rules: map[overrideKey]npmOverride{}, scoped: map[string]bool{}}
	blocked := map[string]bool{}
	add := func(parent, name string, value any, ptr string) {
		spec, ok := value.(string)
		if !ok || !validArchiveNpmName(name) {
			blocked[name] = true
			return
		}
		if parent != "" {
			out.scoped[name] = true
		}
		if spec == "" || spec == "*" {
			return
		}
		if ref, ok := strings.CutPrefix(spec, "$"); ok {
			spec = rootSelector(root, ref)
			if spec == "" {
				blocked[name] = true
				return
			}
		}
		if direct := rootSelector(root, name); parent == "" && direct != "" && direct != spec {
			blocked[name] = true
			return
		}
		out.rules[overrideKey{parent, name}] = npmOverride{spec, source.At(ptr)}
	}
	for key, value := range rules {
		name, qualified := overrideName(key)
		ptr := "/overrides/" + escapePointer(key)
		if qualified {
			blocked[name] = true
		}
		sub, object := value.(map[string]any)
		if !object {
			add("", name, value, ptr)
			continue
		}
		for child, rule := range sub {
			childPtr := ptr + "/" + escapePointer(child)
			if child == "." {
				add("", name, rule, childPtr)
				continue
			}
			target, restricted := overrideName(child)
			if _, nested := rule.(map[string]any); nested {
				// Further levels can shadow any of the global names.
				unsupported("overrides")
				return npmOverrides{}
			}
			if qualified || restricted || !validArchiveNpmName(name) {
				blocked[target] = true
				continue
			}
			add(name, target, rule, childPtr)
		}
	}
	for key := range out.rules {
		if blocked[key.name] {
			delete(out.rules, key)
		}
	}
	for name := range blocked {
		unsupported(name)
	}
	return out
}

func overrideName(key string) (string, bool) {
	if at := strings.LastIndexByte(key, '@'); at > 0 {
		return key[:at], true
	}
	return key, false
}

func rootSelector(root lockPackage, name string) string {
	for _, deps := range []map[string]string{root.DevDependencies, root.OptionalDependencies, root.Dependencies, root.PeerDependencies} {
		if value := deps[name]; value != "" {
			return value
		}
	}
	return ""
}

func (o npmOverrides) lookup(requester, name string) (npmOverride, bool) {
	if o.scoped[name] {
		parent := nameFromLocation(requester)
		if parent == "" {
			return npmOverride{}, false
		}
		rule, ok := o.rules[overrideKey{parent, name}]
		// A non-immediate ancestor could still have selected this rule.
		// Do not silently substitute a global rule in that case.
		return rule, ok
	}
	return o.rules[overrideKey{"", name}], true
}

// A resolved archive URL alone does not establish that it is a valid
// replacement. Local override paths are relative to the project root.
func matchesOverride(spec string, to *item) (bool, bool) {
	if dir, file := strings.CutPrefix(spec, "file:"); file {
		if !localLockLocation(strings.TrimPrefix(dir, "./")) || !localLockLocation(to.location) ||
			strings.Contains("/"+to.location+"/", "/node_modules/") {
			return false, false
		}
		return matchesNpmRequirementAt(spec, to, "")
	}
	if strings.HasPrefix(spec, "npm:") {
		return matchesNpmRequirement(spec, to)
	}
	return matchesNpmRange(spec, to)
}
