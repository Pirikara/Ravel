package python

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/cargo"
	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// Keep only descriptors and a presence index, never the source tree.
type archiveInventory struct {
	common.ArchiveFiles
	code map[string]int
}

func (a *archiveInventory) selectMember(name, rel string, regular bool) bool {
	if !fs.ValidPath(rel) || strings.Contains(rel, "\\") || len(name) > 1024 {
		return false
	}
	if rel == "Cargo.lock" || rel == "Cargo.toml" {
		return true
	}
	if !strings.Contains("/"+rel, "/_vendor/") && !strings.Contains("/"+rel, "/vendor/") {
		return false
	}
	if strings.HasSuffix(rel, ".dist-info/METADATA") || strings.HasSuffix(rel, ".dist-info/RECORD") {
		return true
	}
	switch path.Ext(rel) {
	case ".py", ".so", ".pyd":
		if a.code == nil {
			a.code = map[string]int{}
		}
		if _, seen := a.code[name]; seen {
			a.code[name] = 0
			a.Partial = true
		} else if regular {
			a.code[name] = 1
		} else {
			a.code[name] = 0
		}
	}
	return false
}

func (a *archiveInventory) zip(archive *zip.Reader) {
	for _, f := range archive.File {
		if a.selectMember(f.Name, f.Name, f.Mode().IsRegular()) {
			a.ReadZIP(f, common.MaxArchiveDescriptors)
		}
	}
}

// Require an actual code file listed by this distribution, relative to
// the vendor directory. A detached METADATA or a sample PKG-INFO is not enough.
func (a *archiveInventory) payload(dir string) string {
	r := csv.NewReader(bytes.NewReader(a.Data[dir+"/RECORD"]))
	r.FieldsPerRecord = 3
	for {
		row, err := r.Read()
		if err != nil {
			return ""
		}
		if !fs.ValidPath(row[0]) || strings.ContainsAny(row[0], "\\") || strings.Contains(row[0], ".dist-info/") {
			continue
		}
		name := path.Join(path.Dir(dir), row[0])
		if a.code[name] == 1 {
			return name
		}
	}
}

func (a *archiveInventory) apply(doc *model.Document, root string) {
	owner := &doc.Components[0]
	var names []string
	for name := range a.Data {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, member := range names {
		data := a.Data[member]
		if member == root+"Cargo.toml" || member == root+"Cargo.lock" {
			if !cargo.ArchiveReferences(owner, member, data, strings.HasSuffix(member, ".lock")) {
				a.Partial = true
			}
		}
	}
	parent := owner.ID
	proof := owner.Evidence[0]
	for _, member := range names {
		if !strings.HasSuffix(member, ".dist-info/METADATA") {
			continue
		}
		dir := path.Dir(member)
		headers, ok := parseWheelHeaders(a.Data[member])
		name, version := singleWheelHeader(headers, "name"), singleWheelHeader(headers, "version")
		stem := strings.TrimSuffix(path.Base(dir), ".dist-info")
		payload := a.payload(dir)
		if !ok || singleWheelHeader(headers, "metadata-version") == "" || !distributionName.MatchString(name) || version == "" || !matchesSdist(stem, name, version) || payload == "" {
			a.Partial = true
			continue
		}
		meta, code := proof, proof
		meta.Pointer, code.Pointer = "/"+member, "/"+payload
		c := model.Component{ID: "python-bundle:" + common.ID(parent+"|"+member), Evidence: []model.Evidence{meta, code}}
		identifyDistribution(doc, &c, headers, name, version, member, true)
		common.Bundle(doc, parent, c)
	}
	if a.Partial {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial"})
	}
}

func recordRequirements(doc *model.Document, c *model.Component, headers []wheelHeader, member string) {
	found, partial := false, false
	for _, h := range headers {
		if h.name != "requires-dist" {
			continue
		}
		found = true
		r, ok := parseInstalledRequirement(h.value)
		requirement := r.constraint
		if r.exactVersion != "" {
			requirement = "==" + r.exactVersion
		}
		scope := r.marker
		if r.extras != "" {
			scope = "extras=" + r.extras + " " + scope
		}
		if !ok || !common.ArchiveRef(c, model.ArchiveReference{Path: member, Kind: "declared", Ecosystem: "pypi", Name: r.name, Requirement: requirement, Scope: strings.TrimSpace(scope)}) {
			partial = true
		}
	}
	if found {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "declared_dependencies_unresolved"})
	}
	if partial {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial"})
	}
}
