package javaarchive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// Embedded retains one level of Java payloads inside other package formats.
// A single library may consume the entire 64 MiB retention budget.
type Embedded struct {
	files common.ArchiveFiles
}

func (a *Embedded) ReadTar(name string, h *tar.Header, r io.Reader) {
	if strings.EqualFold(path.Ext(name), ".jar") {
		a.files.PayloadBudget = maxNestedJAR
		a.files.ReadTar(name, h, r, common.MaxNestedPackages)
	}
}

func (a *Embedded) ReadZIP(f *zip.File) {
	if strings.EqualFold(path.Ext(f.Name), ".jar") {
		a.files.PayloadBudget = maxNestedJAR
		a.files.ReadZIP(f, common.MaxNestedPackages)
	}
}

// A shaded library can leave the only pom.properties in an unrelated JAR.
// A literal declaration matched to the full Maven layout identifies the
// enclosing library. Ambiguous suffixes cannot establish an identity.
func declaredJAR(refs []model.ArchiveReference, name string) (*coordinate, string, bool) {
	var match *coordinate
	var source string
	name = "/" + name
	for _, ref := range refs {
		if ref.Ecosystem != "maven" || ref.Kind != "declared" || ref.Scope != "jar" || ref.Requirement == "" {
			continue
		}
		group, artifact, ok := strings.Cut(ref.Name, ":")
		if !ok {
			continue
		}
		v := ref.Requirement
		suffix := "/" + strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + v + "/" + artifact + "-" + v + ".jar"
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		c := coordinate{group, artifact, v}
		if match != nil && *match != c {
			return nil, "", true
		}
		match, source = &c, ref.Path
	}
	return match, source, false
}

func javaMember(f *zip.File) bool {
	return f.Mode().IsRegular() && (strings.EqualFold(f.Name, "META-INF/MANIFEST.MF") ||
		strings.HasSuffix(f.Name, ".class") ||
		(strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties")))
}

// Reserve the expanded sizes before reading any descriptors. A partial
// set of properties could make a shaded JAR appear unambiguous.
type metadataBudget uint64

func (b *metadataBudget) reserve(archive *zip.Reader) bool {
	remaining := *b
	for _, f := range archive.File {
		if !strings.HasPrefix(f.Name, "META-INF/maven/") || (path.Base(f.Name) != "pom.properties" && path.Base(f.Name) != "pom.xml") {
			continue
		}
		if f.UncompressedSize64 > uint64(remaining) {
			return false
		}
		remaining -= metadataBudget(f.UncompressedSize64)
	}
	*b = remaining
	return true
}

// Append records containment beneath the outer package before document sorting.
func (a *Embedded) Append(doc *model.Document, idx *Index) {
	if len(doc.Components) == 0 || len(doc.Components[0].Evidence) == 0 {
		return
	}
	parent := doc.Components[0]
	if parent.Kind != "package" {
		return
	}
	budget := metadataBudget(8 << 20)
	outer := parent.Evidence[0]
	digest := strings.TrimPrefix(outer.InputDigest, "sha256:")
	for _, name := range slices.Sorted(maps.Keys(a.files.Data)) {
		raw := a.files.Data[name]
		if raw == nil {
			continue
		}
		archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil || len(archive.File) > maxArchiveEntries || !slices.ContainsFunc(archive.File, javaMember) {
			a.files.Partial = true
			continue
		}
		hash := sha256.Sum256(raw)
		sha := hex.EncodeToString(hash[:])
		ev := artifactEvidence(outer.InputPath, digest, "/"+name, "java-archive")
		c := model.Component{ID: "java-archive:" + common.ID(parent.ID+"|"+name+"|"+sha), Kind: "file", Name: path.Base(name), Hashes: []model.Hash{{Alg: "SHA-256", Content: sha}}, Evidence: []model.Evidence{ev}}
		if !budget.reserve(archive) {
			a.files.Partial = true
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "artifact_identity_unresolved", Name: name})
			common.Bundle(doc, parent.ID, c)
			continue
		}
		coord, ambiguous, err := identify(archive)
		if err != nil {
			a.files.Partial = true
		}
		declared, member, multiple := declaredJAR(parent.ArchiveReferences, name)
		if ambiguous || multiple {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_archive_metadata", Name: name})
		}
		if multiple {
			coord = nil
		} else if declared != nil {
			if coord != nil && *coord != *declared {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_coordinate_conflict", Name: name, Scope: coord.group + ":" + coord.artifact + "@" + coord.version})
			}
			coord = declared
			proof := outer
			proof.Pointer = "/" + member + "/requirements"
			c.Evidence = append(c.Evidence, proof)
		}
		if declared == nil && !multiple && idx != nil && err == nil {
			key := sha1.Sum(raw)
			var matched bool
			coord, matched = idx.resolve(doc, key[:], name, coord)
			if matched {
				matchEvidence(&c, key[:])
			}
		}
		if coord != nil {
			c.Kind, c.Name, c.Version = "package", coord.group+":"+coord.artifact, coord.version
			setCoordinatePURL(&c, coord)
			addPOMMetadata(doc, archive, *coord, &c, outer.InputPath, digest, name+"!/")
		} else {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "artifact_identity_unresolved", Name: name})
		}
		common.Bundle(doc, parent.ID, c)
	}
	if a.files.Partial {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial", Scope: "jar"})
	}
}
