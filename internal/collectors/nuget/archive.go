package nuget

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/javaarchive"
	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

const (
	maxNupkgBytes  = 512 << 20
	maxNuspecBytes = 2 << 20
)

type archiveDependency struct {
	ID      string `xml:"id,attr"`
	Version string `xml:"version,attr"`
}
type nuspec struct {
	XMLName  xml.Name `xml:"package"`
	Metadata struct {
		Dependencies []archiveDependency `xml:"dependencies>dependency"`
		Groups       []struct {
			Framework    string              `xml:"targetFramework,attr"`
			Dependencies []archiveDependency `xml:"dependency"`
		} `xml:"dependencies>group"`
		ID      string `xml:"id"`
		License struct {
			Type  string `xml:"type,attr"`
			Value string `xml:",chardata"`
		} `xml:"license"`
		LicenseURL string `xml:"licenseUrl"`
		Version    string `xml:"version"`
		Repository struct {
			Type string `xml:"type,attr"`
			URL  string `xml:"url,attr"`
		} `xml:"repository"`
	} `xml:"metadata"`
}

// CollectArchive observes an actual NuGet package archive. The nuspec records
// declared metadata, while the SHA-256 covers the exact supplied bytes.
func CollectArchive(file, project string) (model.Document, error) {
	return CollectArchiveWithIndex(file, project, nil)
}

func CollectArchiveWithIndex(file, project string, idx *javaarchive.Index) (model.Document, error) {
	info, err := os.Stat(file)
	if err != nil {
		return model.Document{}, err
	}
	if info.IsDir() || info.Size() > maxNupkgBytes {
		return model.Document{}, fmt.Errorf("NuGet archive is not a file or exceeds %d bytes", maxNupkgBytes)
	}
	input, err := os.Open(file)
	if err != nil {
		return model.Document{}, err
	}
	hasher := sha256.New()
	_, err = io.Copy(hasher, input)
	_ = input.Close()
	if err != nil {
		return model.Document{}, err
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	archive, err := zip.OpenReader(file)
	if err != nil {
		return model.Document{}, fmt.Errorf("invalid NuGet archive: %w", err)
	}
	defer archive.Close()
	return inspectNuGet(&archive.Reader, file, project, digest, true, idx)
}

func inspectNuGet(archive *zip.Reader, file, project, digest string, outer bool, idx *javaarchive.Index) (model.Document, error) {
	if len(archive.File) > 10000 {
		return model.Document{}, fmt.Errorf("NuGet archive contains too many entries")
	}
	doc := common.NewDocument(file, project, "nuget-archive", nil)
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "artifact_graph_partial"})
	ev := model.Evidence{Collector: "nuget-archive", InputPath: file, InputDigest: "sha256:" + digest, Method: "artifact-inspection"}
	component := model.Component{ID: "nuget-archive:" + common.ID(digest), Kind: "file", Name: filepath.Base(file), Hashes: []model.Hash{{Alg: "SHA-256", Content: digest}}, Evidence: []model.Evidence{ev}}
	var descriptor *zip.File
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() || strings.Contains(entry.Name, "/") || !strings.EqualFold(path.Ext(entry.Name), ".nuspec") {
			continue
		}
		if descriptor != nil {
			descriptor = nil
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_archive_metadata"})
			break
		}
		descriptor = entry
	}
	if descriptor == nil {
		if len(doc.Coverage.Issues) == 1 {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_archive_metadata"})
		}
	} else {
		if descriptor.UncompressedSize64 > maxNuspecBytes {
			return model.Document{}, fmt.Errorf("NuGet nuspec exceeds %d bytes", maxNuspecBytes)
		}
		reader, err := descriptor.Open()
		if err != nil {
			return model.Document{}, err
		}
		metadata, err := io.ReadAll(io.LimitReader(reader, maxNuspecBytes+1))
		_ = reader.Close()
		if err != nil || len(metadata) > maxNuspecBytes {
			return model.Document{}, fmt.Errorf("NuGet nuspec could not be read within limit")
		}
		var spec nuspec
		if err := xml.Unmarshal(metadata, &spec); err != nil {
			return model.Document{}, fmt.Errorf("invalid NuGet nuspec: %w", err)
		}
		id := strings.TrimSpace(spec.Metadata.ID)
		version := strings.TrimSpace(spec.Metadata.Version)
		if id != "" && version != "" && !strings.ContainsAny(id+version, " \t\r\n") {
			component.Kind, component.Name, component.Version = "package", id, version
			record := func(deps []archiveDependency, scope string) {
				for _, dep := range deps {
					if !common.ArchiveRef(&component, model.ArchiveReference{Path: descriptor.Name, Kind: "declared", Ecosystem: "nuget", Name: dep.ID, Requirement: dep.Version, Scope: scope}) {
						doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial"})
						break
					}
				}
			}
			record(spec.Metadata.Dependencies, "")
			for _, group := range spec.Metadata.Groups {
				record(group.Dependencies, group.Framework)
			}
			licenseEvidence := ev
			licenseEvidence.Pointer = "/" + descriptor.Name + "/metadata/license"
			kind := "notice"
			switch spec.Metadata.License.Type {
			case "expression":
				kind = "expression"
			case "file":
				kind = "file"
			}
			component.Licenses = licensing.Declare(strings.TrimSpace(spec.Metadata.License.Value), kind, licenseEvidence)
			licenseEvidence.Pointer = "/" + descriptor.Name + "/metadata/licenseUrl"
			component.Licenses = append(component.Licenses, licensing.Declare(spec.Metadata.LicenseURL, "url", licenseEvidence)...)
		} else {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_archive_identity"})
		}
		if spec.Metadata.Repository.URL != "" {
			clean := safeurl.Clean(spec.Metadata.Repository.URL)
			if clean == "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_source", Name: component.Name})
			} else {
				developmentEvidence := ev
				developmentEvidence.Pointer = "/" + descriptor.Name + "/metadata/repository/@url"
				doc.Development = append(doc.Development, model.Development{Occurrence: component.ID, SafeURL: clean, Status: "declared", Evidence: developmentEvidence})
			}
		}
	}
	if component.Kind == "package" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "distribution_source_unavailable", Name: component.Name})
	}
	doc.Components = append(doc.Components, component)
	doc.Origins = append(doc.Origins, model.Origin{Occurrence: component.ID, Kind: "local", Status: "confirmed", Evidence: ev})
	if outer && component.Kind == "package" {
		var files common.ArchiveFiles
		var jars javaarchive.Embedded
		for _, f := range archive.File {
			jars.ReadZIP(f)
			if strings.EqualFold(path.Ext(f.Name), ".nupkg") {
				files.ReadZIP(f, common.MaxNestedPackages)
			}
		}
		jars.Append(&doc, idx)
		files.NestedPackages(&doc, func(data []byte) (model.Document, error) {
			z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				return model.Document{}, err
			}
			return inspectNuGet(z, file, project, fmt.Sprintf("%x", sha256.Sum256(data)), false, nil)
		})
	}
	common.Finalize(&doc)
	return doc, nil
}
