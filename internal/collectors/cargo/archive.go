package cargo

import (
	"maps"
	"slices"

	"github.com/pelletier/go-toml/v2"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// ArchiveReferences works entirely from archive members. Do not consult
// sibling files on the host or treat a lock entry as a shipped crate.
func ArchiveReferences(owner *model.Component, file string, data []byte, lock bool) bool {
	valid := true
	if lock {
		var l lockfile
		if toml.Unmarshal(data, &l) != nil || (l.Version != 3 && l.Version != 4) || len(l.Package) == 0 {
			return false
		}
		for _, p := range l.Package {
			if p.Version == "" || !common.ArchiveRef(owner, model.ArchiveReference{Path: file, Kind: "locked", Ecosystem: "cargo", Name: p.Name, Version: p.Version}) {
				valid = false
			}
		}
		return valid
	}
	var m manifest
	if toml.Unmarshal(data, &m) != nil {
		return false
	}
	add := func(deps map[string]any, scope string) {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			raw := deps[name]
			constraint, _ := raw.(string)
			if spec, ok := raw.(map[string]any); ok {
				constraint, _ = spec["version"].(string)
				if original, ok := spec["package"].(string); ok {
					name = original
				}
			}
			if !common.ArchiveRef(owner, model.ArchiveReference{Path: file, Kind: "declared", Ecosystem: "cargo", Name: name, Requirement: constraint, Scope: scope}) {
				valid = false
			}
		}
	}
	add(m.Dependencies, "dependencies")
	add(m.BuildDependencies, "build-dependencies")
	add(m.DevDependencies, "dev-dependencies")
	for _, target := range slices.Sorted(maps.Keys(m.Target)) {
		group := m.Target[target]
		add(group.Dependencies, "target."+target+".dependencies")
		add(group.DevDependencies, "target."+target+".dev-dependencies")
		add(group.BuildDependencies, "target."+target+".build-dependencies")
	}
	return valid
}
