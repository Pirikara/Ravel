package common

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"cmp"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

// ArchiveFiles retains only selected regular members, with a shared budget
// across the whole archive. A duplicate path cannot identify a package.
type ArchiveFiles struct {
	Data map[string][]byte
	// PayloadBudget allows a single binary to consume the whole budget.
	// Metadata defaults to 2 MiB per file and 16 MiB in aggregate.
	PayloadBudget int64
	total         int64
	Partial       bool
}

const MaxNestedPackages = 64
const MaxArchiveDescriptors = 4096

// Register paths before checking the file type or budget. Even after reaching
// the retention limit, a later duplicate invalidates an earlier member.
func (a *ArchiveFiles) reserve(name string, size int64, regular bool, limit int) bool {
	if a.Data == nil {
		a.Data = map[string][]byte{}
	}
	if _, ok := a.Data[name]; ok {
		a.Data[name] = nil
		a.Partial = true
		return false
	}
	if !fs.ValidPath(name) || strings.Contains(name, "\\") || len(name) > 1024 || len(a.Data) >= limit {
		a.Partial = true
		return false
	}
	a.Data[name] = nil
	maximum, budget := int64(2<<20), int64(16<<20)
	if a.PayloadBudget > 0 {
		budget = min(a.PayloadBudget, 64<<20)
		maximum = budget
	}
	if !regular || size <= 0 || size > maximum || size > budget-a.total {
		a.Partial = true
		return false
	}
	a.total += size
	return true
}

func (a *ArchiveFiles) ReadZIP(f *zip.File, limit int) {
	if !a.reserve(f.Name, int64(f.UncompressedSize64), f.Mode().IsRegular(), limit) {
		return
	}
	r, err := f.Open()
	if err != nil {
		a.Partial = true
		return
	}
	defer r.Close()
	a.read(f.Name, int64(f.UncompressedSize64), r)
}

func (a *ArchiveFiles) ReadTar(name string, h *tar.Header, r io.Reader, limit int) {
	if a.reserve(name, h.Size, h.Typeflag == tar.TypeReg, limit) {
		a.read(name, h.Size, r)
	}
}

func (a *ArchiveFiles) read(name string, size int64, r io.Reader) {
	// Read through EOF to verify ZIP checksums and reject size mismatches.
	// Leave room for the final read without growing a large buffer.
	data := bytes.NewBuffer(make([]byte, 0, size+bytes.MinRead))
	n, err := data.ReadFrom(io.LimitReader(r, size+1))
	if err != nil || n != size {
		a.Partial = true
		return
	}
	a.Data[name] = data.Bytes()
}

func Bundle(doc *model.Document, parent string, c model.Component) {
	proof := c.Evidence[0]
	doc.Components = append(doc.Components, c)
	doc.Edges = append(doc.Edges, model.Edge{From: parent, To: c.ID, Kind: "contains", Evidence: proof})
	doc.Origins = append(doc.Origins, model.Origin{Occurrence: c.ID, Kind: "local", Status: "confirmed", Evidence: proof})
}

// Archive references are evidence on the owning component. In particular,
// a range or URL from a manifest must never become a package version.
func ArchiveRef(c *model.Component, r model.ArchiveReference) bool {
	if r.Kind == "locked" && (r.Version == "" || strings.ContainsAny(r.Version, "/:@<>=~^*|")) {
		return false
	}
	if (r.Ecosystem != "maven" && strings.Contains(r.Name, ":")) || r.Name == "" || len(r.Name) > 256 || len(r.Version) > 256 || len(r.Scope) > 1024 ||
		strings.ContainsAny(r.Name+r.Version, " \r\n\t\\\x00") || strings.ContainsAny(r.Scope, "\r\n\x00") || strings.Contains(r.Scope, "://") || len(c.ArchiveReferences) >= 10000 {
		return false
	}
	if len(r.Requirement) > 1024 || strings.ContainsAny(r.Requirement, "/@:\\\r\n\x00") {
		r.Requirement = ""
	}
	c.ArchiveReferences = append(c.ArchiveReferences, r)
	return true
}

func sortArchiveRefs(refs []model.ArchiveReference) {
	slices.SortFunc(refs, func(a, b model.ArchiveReference) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Requirement, b.Requirement))
	})
}

// NestedPackages imports one bounded level of complete package archives.
// Re-key every occurrence by path so identical payloads remain distinguishable.
func (a *ArchiveFiles) NestedPackages(doc *model.Document, parse func([]byte) (model.Document, error)) {
	parent := doc.Components[0]
	if parent.Kind != "package" {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(a.Data)) {
		raw := a.Data[name]
		if raw == nil {
			continue
		}
		child, err := parse(raw)
		if err != nil || len(child.Components) != 1 || child.Components[0].Kind != "package" {
			a.Partial = true
			continue
		}
		c := child.Components[0]
		proof := parent.Evidence[0]
		proof.Pointer = "/" + name
		c.ID = doc.Coverage.Manager + ":" + ID(parent.ID+"|"+name+"|"+c.ID)
		c.Evidence = []model.Evidence{proof}
		for i := range c.Licenses {
			for j, ev := range c.Licenses[i].Evidence {
				copy := proof
				copy.Pointer += "!" + ev.Pointer
				c.Licenses[i].Evidence[j] = copy
			}
		}
		for i := range c.ArchiveReferences {
			c.ArchiveReferences[i].Path = name + "!/" + c.ArchiveReferences[i].Path
		}
		for _, d := range child.Development {
			path := d.Evidence.Pointer
			d.Occurrence = c.ID
			d.Evidence = proof
			d.Evidence.Pointer += "!" + path
			doc.Development = append(doc.Development, d)
		}
		for _, issue := range child.Coverage.Issues {
			if issue.Code != "artifact_graph_partial" {
				issue.Scope = name
				doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
			}
		}
		Bundle(doc, parent.ID, c)
	}
	if a.Partial {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial"})
	}
}
