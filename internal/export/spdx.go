package export

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
)

type spdxExternalRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type spdxPackage struct {
	ID               string            `json:"SPDXID"`
	Name             string            `json:"name"`
	Version          string            `json:"versionInfo,omitempty"`
	Purpose          string            `json:"primaryPackagePurpose"`
	Comment          string            `json:"comment,omitempty"`
	DownloadLocation string            `json:"downloadLocation"`
	SourceInfo       string            `json:"sourceInfo,omitempty"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	LicenseComments  string            `json:"licenseComments,omitempty"`
	CopyrightText    string            `json:"copyrightText"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
	Checksums        []spdxChecksum    `json:"checksums,omitempty"`
	Supplier         string            `json:"supplier,omitempty"`
}

type spdxRelationship struct {
	Comment string `json:"comment,omitempty"`
	From    string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	To      string `json:"relatedSpdxElement"`
}

type spdxDocument struct {
	Version           string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	ID                string             `json:"SPDXID"`
	Name              string             `json:"name"`
	Namespace         string             `json:"documentNamespace"`
	CreationInfo      spdxCreationInfo   `json:"creationInfo"`
	DocumentDescribes []string           `json:"documentDescribes"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships,omitempty"`
	Comment           string             `json:"comment,omitempty"`
}

type spdxCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

// SPDX23 keeps conditional links separate from DEPENDS_ON and CONTAINS.
// Ravel JSON remains the source for declaration evidence and scan coverage.
func SPDX23(doc model.Document) ([]byte, error) {
	metadata, err := sbommeta.ForExport(doc)
	if err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	createdText := metadata.Timestamp
	creators := []string{"Tool: " + metadata.Tool.Name}
	if metadata.Tool.Version != "" {
		creators[0] += "-" + metadata.Tool.Version
	}
	for _, author := range metadata.Authors {
		value := "Person: " + author.Name
		if author.Email != "" {
			value += " (" + author.Email + ")"
		}
		creators = append(creators, value)
	}
	if metadata.Organization != "" {
		creators = append(creators, "Organization: "+metadata.Organization)
	}
	metaJSON, _ := json.Marshal(metadata)
	contentHash := sha256.Sum256(append(canonical, []byte("\x00"+createdText)...))
	out := spdxDocument{
		Version: "SPDX-2.3", DataLicense: "CC0-1.0", ID: "SPDXRef-DOCUMENT",
		Name: doc.Project, Namespace: "https://spdx.org/spdxdocs/ravel-" + hex.EncodeToString(contentHash[:]),
		CreationInfo:      spdxCreationInfo{Created: createdText, Creators: creators},
		Comment:           "Ravel generation metadata: " + string(metaJSON),
		DocumentDescribes: []string{"SPDXRef-Root"}, Packages: []spdxPackage{},
	}
	root := spdxPackage{ID: "SPDXRef-Root", Name: doc.Project, Purpose: "APPLICATION", DownloadLocation: "NOASSERTION", LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION", CopyrightText: "NOASSERTION"}
	root.Supplier = "NOASSERTION"
	if doc.Root != nil && doc.Root.Name != "" {
		root.Name = doc.Root.Name
		root.Version = doc.Root.Version
		applySPDXLicenses(&root, doc.Root.Licenses)
		applySPDXEntities(&root, doc.Root.Supplier, doc.Root.Manufacturer)
	}
	for _, group := range []struct {
		kind  string
		items []model.VersionRequirement
	}{{"runtime", doc.Runtimes}, {"tool", doc.Tools}} {
		for _, runtime := range group.items {
			if root.Comment != "" {
				root.Comment += "; "
			}
			root.Comment += "Repository " + group.kind + " declaration (not installed): " + runtime.Name + " " + runtime.Relation + " " + runtime.Requirement
			if runtime.Scope != "" {
				root.Comment += " scope=" + strconv.Quote(runtime.Scope)
			}
			if runtime.Integrity != "" {
				root.Comment += " integrity=" + runtime.Integrity
			}
			if runtime.PURL != "" {
				root.Comment += " purl=" + runtime.PURL + " (" + runtime.PURLBasis + ")"
			}
			for _, s := range runtime.Sources {
				root.Comment += " " + s.Kind + "[" + s.Status
				if s.Platform != "" {
					root.Comment += "," + s.Platform
				}
				if s.Redacted {
					root.Comment += ",redacted"
				}
				root.Comment += "]=" + s.SafeURL
			}
			if runtime.Policy != "" {
				root.Comment += " (policy " + runtime.Policy + ")"
			}
		}
	}
	for _, provenance := range doc.Git {
		if root.Comment != "" {
			root.Comment += "; "
		}
		root.Comment += "Ravel Git commit: " + provenance.Commit
		if provenance.Dirty {
			root.Comment += " (dirty worktree)"
		} else {
			root.Comment += " (clean worktree)"
		}
		if provenance.Scope != "" {
			root.Comment += " scope=" + strconv.Quote(provenance.Scope)
		}
		if provenance.RequestedURL != "" {
			root.Comment += " requested=" + strconv.Quote(provenance.RequestedURL)
		}
		if provenance.RequestedRef != "" {
			root.Comment += " ref=" + strconv.Quote(provenance.RequestedRef)
		}
	}
	for _, source := range doc.Development {
		if source.Occurrence == "root" {
			applySPDXDevelopment(&root, []model.Development{source})
		}
	}
	out.Packages = append(out.Packages, root)
	lockAnnotations := imageLockAnnotations(doc)
	origins := map[string][]model.Origin{}
	for _, o := range doc.Origins {
		origins[o.Occurrence] = append(origins[o.Occurrence], o)
	}
	ids := map[string]string{"root": root.ID}
	for _, c := range doc.Components {
		if c.ID == "" || c.ID == "root" {
			return nil, fmt.Errorf("invalid component ID %q", c.ID)
		}
		if _, exists := ids[c.ID]; exists {
			return nil, fmt.Errorf("duplicate component ID %q", c.ID)
		}
		idHash := sha256.Sum256([]byte(c.ID))
		id := "SPDXRef-Package-" + hex.EncodeToString(idHash[:])
		ids[c.ID] = id
		purpose := "LIBRARY"
		if c.Kind == "module" || c.Kind == "file" {
			purpose = "FILE"
		} else if c.Kind == "application" {
			purpose = "APPLICATION"
		} else if c.Kind == "container" {
			purpose = "CONTAINER"
		}
		item := spdxPackage{ID: id, Name: c.Name, Version: c.Version, Purpose: purpose, DownloadLocation: "NOASSERTION", LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION", CopyrightText: "NOASSERTION"}
		if c.Kubernetes != nil {
			data, _ := json.Marshal(c.Kubernetes)
			item.Comment = "Ravel Kubernetes declaration: " + string(data)
		}
		if c.Image != nil {
			data, _ := json.Marshal(c.Image)
			item.Comment = "Ravel image identity: " + string(data)
		}
		item.Supplier = "NOASSERTION"
		applySPDXEntities(&item, c.Supplier, c.Manufacturer)
		applySPDXLicenses(&item, c.Licenses)
		item.SourceInfo = packageSourceInfo(origins[c.ID], c)
		item.DownloadLocation = packageDownloadLocation(origins[c.ID], c)
		if c.Context != "" {
			if item.Comment != "" {
				item.Comment += "; "
			}
			item.Comment += "Ravel context: " + c.Context
		}
		if method := javaIdentityMethod(c); method != "" {
			if item.Comment != "" {
				item.Comment += "; "
			}
			item.Comment += "Ravel identity method: " + method
		}
		if c.PURLBasis != "" {
			if item.Comment != "" {
				item.Comment += "; "
			}
			item.Comment += "Ravel PURL basis: " + c.PURLBasis + " (registry origin unverified)"
		}
		if len(c.Patches) > 0 {
			for _, hash := range c.Hashes {
				if item.Comment != "" {
					item.Comment += "; "
				}
				item.Comment += "Ravel base artifact hash: " + hash.Alg + ":" + hash.Content
			}
			for _, patch := range c.Patches {
				if item.Comment != "" {
					item.Comment += "; "
				}
				item.Comment += "Ravel patch: " + strconv.Quote(patch.Path) + " status=" + patch.Status
				if patch.Hash != nil {
					item.Comment += " hash=" + patch.Hash.Alg + ":" + patch.Hash.Content
				}
			}
		}
		for _, source := range doc.Development {
			if source.Occurrence == c.ID {
				applySPDXDevelopment(&item, []model.Development{source})
			}
		}
		if c.PURL != "" {
			item.ExternalRefs = []spdxExternalRef{{Category: "PACKAGE-MANAGER", Type: "purl", Locator: c.PURL}}
		}
		for _, h := range c.Hashes {
			if len(c.Patches) > 0 {
				continue
			}
			algorithm := strings.ReplaceAll(strings.ToUpper(h.Alg), "-", "")
			if algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA384" && algorithm != "SHA512" && algorithm != "MD5" {
				continue
			}
			item.Checksums = append(item.Checksums, spdxChecksum{Algorithm: algorithm, Value: strings.ToLower(h.Content)})
		}
		var comments strings.Builder
		comments.WriteString(item.Comment)
		for _, annotation := range append(lockAnnotations[c.ID], archiveAnnotations(c)...) {
			if comments.Len() > 0 {
				comments.WriteString("; ")
			}
			comments.WriteString(annotation.Name + "=" + annotation.Value)
		}
		item.Comment = comments.String()
		out.Packages = append(out.Packages, item)
	}
	seen := map[spdxRelationship]bool{}
	for _, e := range doc.Edges {
		if isImageLockEdge(e) {
			continue
		}
		from, okFrom := ids[e.From]
		to, okTo := ids[e.To]
		if !okFrom || !okTo {
			return nil, fmt.Errorf("dependency references unknown component: %q -> %q", e.From, e.To)
		}
		relType := "DEPENDS_ON"
		if e.Kind == "observed" || e.Kind == "contains" {
			relType = "CONTAINS"
		}
		rel := spdxRelationship{From: from, Type: relType, To: to}
		if e.Condition != "" {
			rel.Type = "OTHER"
			rel.Comment = conditionalEdgeName + "=" + conditionalValue(e, "")
		}
		if !seen[rel] {
			out.Relationships = append(out.Relationships, rel)
			seen[rel] = true
		}
	}
	sort.Slice(out.Relationships, func(i, j int) bool {
		a, b := out.Relationships[i], out.Relationships[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To == b.To && a.Type == b.Type {
			return a.Comment < b.Comment
		}
		if a.To == b.To {
			return a.Type < b.Type
		}
		return a.To < b.To
	})
	return json.MarshalIndent(out, "", "  ")
}
