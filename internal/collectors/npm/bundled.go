package npm

import (
	"encoding/json"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
)

func declaredPackages(c *model.Component, member string, pkg archiveManifest) bool {
	ok := true
	add := func(scope string, deps map[string]string) {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			spec := deps[name]
			if !validArchiveNpmName(name) || !common.ArchiveRef(c, model.ArchiveReference{Path: member, Ecosystem: "npm", Kind: "declared", Name: name, Requirement: spec, Scope: scope}) {
				ok = false
			}
		}
	}
	add("dependencies", pkg.Dependencies)
	add("devDependencies", pkg.DevDependencies)
	add("optionalDependencies", pkg.OptionalDependencies)
	add("peerDependencies", pkg.PeerDependencies)
	return ok
}

func lockedPackages(c *model.Component, member string, data []byte) bool {
	var lock lockfile
	if json.Unmarshal(data, &lock) != nil || lock.LockfileVersion < 2 || lock.LockfileVersion > 3 || lock.Packages == nil {
		return false
	}
	valid := true
	for _, loc := range slices.Sorted(maps.Keys(lock.Packages)) {
		p := lock.Packages[loc]
		if loc == "" || p.Link {
			continue
		}
		name := p.Name
		if name == "" {
			name = nameFromLocation(loc)
		}
		if !fs.ValidPath(loc) || !validArchiveNpmName(name) || p.Version == "" || !common.ArchiveRef(c, model.ArchiveReference{Path: member, Ecosystem: "npm", Kind: "locked", Name: name, Version: p.Version, Scope: loc}) {
			valid = false
		}
	}
	return valid
}

// Return the closest installed package directory. A descendant's files
// cannot establish that the containing package also ships a payload.
func bundleDir(member string) string {
	if !strings.HasPrefix(member, "package/node_modules/") || !fs.ValidPath(member) || strings.Contains(member, "\\") || len(member) > 1024 {
		return ""
	}
	end := strings.LastIndex(member, "/node_modules/") + len("/node_modules/")
	base, tail := member[:end], member[end:]
	name, rest, ok := strings.Cut(tail, "/")
	if strings.HasPrefix(name, "@") {
		var sub string
		sub, rest, ok = strings.Cut(rest, "/")
		name += "/" + sub
	}
	if !ok || rest == "" || !validArchiveNpmName(name) {
		return ""
	}
	return base + name
}

func addBundles(doc *model.Document, files common.ArchiveFiles, payload map[string]string, bundled bool) {
	if doc.Components[0].Kind != "package" {
		if bundled {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "bundled_dependencies_unscanned"})
		}
		return
	}
	for _, member := range []string{"package/npm-shrinkwrap.json", "package/package-lock.json"} {
		if data, ok := files.Data[member]; ok && !lockedPackages(&doc.Components[0], member, data) {
			files.Partial = true
		}
	}
	root := doc.Components[0]
	ids := map[string]string{"package": root.ID}
	unidentifiedPayloads := len(payload)
	var dirs []string
	for member := range files.Data {
		if strings.HasSuffix(member, "/package.json") {
			dirs = append(dirs, path.Dir(member))
		}
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		member := dir + "/package.json"
		data := files.Data[member]
		var pkg archiveManifest
		parent := ids[dir[:strings.LastIndex(dir, "/node_modules/")]]
		if parent == "" || json.Unmarshal(data, &pkg) != nil || !validArchiveNpmName(pkg.Name) || pkg.Version == "" || strings.ContainsAny(pkg.Version, " \t\n\r/:\\") {
			files.Partial = true
			continue
		}
		ev := root.Evidence[0]
		ev.Pointer = "/" + member
		evidence := []model.Evidence{ev}
		if payloadMember := payload[dir]; payloadMember != "" {
			payloadEvidence := ev
			payloadEvidence.Pointer = "/" + payloadMember
			evidence = append(evidence, payloadEvidence)
			unidentifiedPayloads--
		}
		c := model.Component{ID: "npm-bundle:" + common.ID(root.ID+"|"+dir), Kind: "package", Name: pkg.Name, Version: pkg.Version, Evidence: evidence, Licenses: licensing.JSONFields(data, ev)}
		c.PURL, c.PURLBasis = common.NpmPURL(pkg.Name, pkg.Version), "ecosystem_inferred"
		ids[dir] = c.ID
		if !declaredPackages(&c, member, pkg) {
			files.Partial = true
		}
		common.CollectNodeDevelopment(doc, c.ID, data, ev)
		common.Bundle(doc, parent, c)
	}
	if bundled && len(ids) == 1 || unidentifiedPayloads > 0 || files.Partial {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial"})
	}
}
