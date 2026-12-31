package bundler

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/javaarchive"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

const maxGemBytes = 512 << 20
const maxGemMetadataCompressed = 8 << 20
const maxGemMetadata = 4 << 20
const maxGemEntries = 10000
const maxGemUnpackedBytes = 512 << 20

// CollectArchive observes a RubyGems archive. A .gem file does not prove
// which registry served it. The gemspec identifies the package and platform.
func CollectArchive(file, project string) (model.Document, error) {
	input, err := os.Open(file)
	if err != nil {
		return model.Document{}, err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return model.Document{}, err
	}
	if info.IsDir() || info.Size() < 0 || info.Size() > maxGemBytes {
		return model.Document{}, fmt.Errorf("gem archive is not a file or exceeds %d bytes", maxGemBytes)
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, input); err != nil {
		return model.Document{}, err
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return model.Document{}, err
	}
	var files gemPayload
	budget := int64(maxGemUnpackedBytes)
	doc, err := inspectGem(input, file, project, digest, &files, &budget)
	if err != nil {
		return model.Document{}, err
	}
	files.jars.Append(&doc)
	files.NestedPackages(&doc, func(data []byte) (model.Document, error) {
		return inspectGem(bytes.NewReader(data), file, project, fmt.Sprintf("%x", sha256.Sum256(data)), nil, &budget)
	})
	common.Finalize(&doc)
	return doc, nil
}

type gemPayload struct {
	common.ArchiveFiles
	jars javaarchive.Embedded
}

func inspectGem(input io.Reader, file, project, digest string, files *gemPayload, budget *int64) (model.Document, error) {
	limited := &io.LimitedReader{R: input, N: maxGemBytes + 1}
	archive := tar.NewReader(limited)
	var metadata []byte
	var metadataPath string
	metadataCount := 0
	dataCount := 0
	invalidData := false
	entryCount := 0
	for {
		entry, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return model.Document{}, fmt.Errorf("invalid gem archive: %w", err)
		}
		entryCount++
		if entryCount > maxGemEntries || limited.N <= 0 {
			return model.Document{}, fmt.Errorf("gem archive exceeds scan limits")
		}
		if entry.Name == "data.tar.gz" {
			dataCount++
			if entry.Typeflag != tar.TypeReg && entry.Typeflag != tar.TypeRegA {
				invalidData = true
			} else if err := validateGemData(archive, files, budget); err != nil {
				return model.Document{}, fmt.Errorf("invalid gem contents: %w", err)
			}
			continue
		}
		if entry.Name != "metadata.gz" && entry.Name != "metadata" {
			continue
		}
		metadataCount++
		metadataPath = entry.Name
		if entry.Typeflag != tar.TypeReg && entry.Typeflag != tar.TypeRegA {
			continue
		}
		if entry.Size < 0 || entry.Size > maxGemMetadataCompressed {
			return model.Document{}, fmt.Errorf("gem metadata exceeds %d bytes", maxGemMetadataCompressed)
		}
		var reader io.Reader = archive
		if entry.Name == "metadata.gz" {
			compressed, err := gzip.NewReader(archive)
			if err != nil {
				return model.Document{}, fmt.Errorf("invalid gem metadata compression: %w", err)
			}
			reader = compressed
			metadata, err = io.ReadAll(io.LimitReader(reader, maxGemMetadata+1))
			closeErr := compressed.Close()
			if err != nil || closeErr != nil || len(metadata) > maxGemMetadata {
				return model.Document{}, fmt.Errorf("gem metadata could not be read within limit")
			}
		} else {
			metadata, err = io.ReadAll(io.LimitReader(reader, maxGemMetadata+1))
			if err != nil || len(metadata) > maxGemMetadata {
				return model.Document{}, fmt.Errorf("gem metadata could not be read within limit")
			}
		}
	}
	doc := common.NewDocument(file, project, "ruby-gem", nil)
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "artifact_graph_partial"})
	ev := model.Evidence{Collector: "ruby-gem", InputPath: file, InputDigest: "sha256:" + digest, Method: "artifact-inspection"}
	component := model.Component{ID: "ruby-gem:" + common.ID(digest), Kind: "file", Name: filepath.Base(file), Hashes: []model.Hash{{Alg: "SHA-256", Content: digest}}, Evidence: []model.Evidence{ev}}
	switch {
	case metadataCount == 0:
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_archive_metadata"})
	case metadataCount > 1 || dataCount > 1:
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ambiguous_archive_metadata"})
	case dataCount == 0 || invalidData:
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "invalid_archive_metadata"})
	default:
		name, version, platform, source, homepage, hasDependencies, ok := parseGemMetadata(metadata, &component, metadataPath, &doc)
		if !ok {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "invalid_archive_metadata"})
		} else {
			component.Kind, component.Name, component.Version, component.Platform = "package", name, version, platform
			component.PURL, component.PURLBasis = gemPURL(name, version, platform), "ecosystem_inferred"
			licenseEvidence := ev
			licenseEvidence.Pointer = "/" + metadataPath
			component.Licenses = archiveLicenses(metadata, licenseEvidence)
			if hasDependencies {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "declared_dependencies_unresolved"})
			}
			if source == "" {
				if candidate := common.RepositoryHomepage(homepage); candidate != "" {
					devEvidence := ev
					devEvidence.Pointer = "/" + metadataPath + "/homepage"
					common.AddDevelopment(&doc, component.ID, candidate, "inferred_from_homepage", devEvidence)
				}
			}
			if source != "" {
				clean := safeurl.Clean(source)
				if clean == "" {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_development_source", Name: name})
				} else {
					devEvidence := ev
					devEvidence.Pointer = "/" + metadataPath + "/metadata/source_code_uri"
					doc.Development = append(doc.Development, model.Development{Occurrence: component.ID, SafeURL: clean, Status: "declared", Evidence: devEvidence})
				}
			}
		}
	}
	if component.Kind == "package" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "distribution_source_unavailable", Name: component.Name})
	}
	doc.Components = append(doc.Components, component)
	doc.Origins = append(doc.Origins, model.Origin{Occurrence: component.ID, Kind: "local", Status: "confirmed", Evidence: ev})
	return doc, nil
}

func validateGemData(input io.Reader, files *gemPayload, budget *int64) error {
	compressed, err := gzip.NewReader(input)
	if err != nil {
		return err
	}
	defer compressed.Close()
	limited := &io.LimitedReader{R: compressed, N: *budget + 1}
	defer func() { *budget = max(0, limited.N-1) }()
	archive := tar.NewReader(limited)
	count := 0
	for {
		h, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if files != nil {
			files.jars.ReadTar("data.tar.gz!/"+h.Name, h, archive)
		}
		if files != nil && strings.HasSuffix(h.Name, ".gem") {
			files.ReadTar("data.tar.gz!/"+h.Name, h, archive, common.MaxNestedPackages)
		}
		count++
		if count > maxGemEntries || limited.N <= 0 {
			return fmt.Errorf("gem contents exceed scan limits")
		}
	}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return err
	}
	if limited.N <= 0 {
		return fmt.Errorf("gem contents exceed uncompressed size limit")
	}
	return nil
}

// JRuby jar-dependencies supports both "group:artifact, version" and
// "group, artifact, version". Only literal coordinates can corroborate a file.
var jarRequirement = regexp.MustCompile(`^jar\s+([[:alnum:]_-]+(?:\.[[:alnum:]_-]+)*)\s*[:,]\s*([[:alnum:]_-][[:alnum:]_.-]*)\s*,\s*([[:alnum:]][[:alnum:]_.+-]*)$`)

var archiveGemRequirementVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// The YAML parser has already bound an alias to its anchor. Inspect that
// node without expanding its children or following an alias chain.
func gemRequirementNode(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode {
		return node.Alias
	}
	return node
}

// RubyGems serializes a requirement as a list of operator and version pairs.
func gemArchiveRequirement(dependency *yaml.Node) (string, bool) {
	requirement := gemRequirementNode(gemField(dependency, "requirement"))
	if requirement == nil || requirement.Tag == "!!null" {
		requirement = gemRequirementNode(gemField(dependency, "version_requirements"))
	}
	if requirement == nil || requirement.Tag == "!!null" {
		return "", true
	}
	items := gemRequirementNode(gemField(requirement, "requirements"))
	if requirement.Tag != "!ruby/object:Gem::Requirement" || items == nil || items.Kind != yaml.SequenceNode || len(items.Content) == 0 {
		return "", false
	}
	var result strings.Builder
	separator := ""
	for _, raw := range items.Content {
		item := gemRequirementNode(raw)
		if item == nil || item.Kind != yaml.SequenceNode || len(item.Content) != 2 {
			return "", false
		}
		operator := gemScalar(gemRequirementNode(item.Content[0]))
		switch operator {
		case "=", "!=", ">", "<", ">=", "<=", "~>":
		default:
			return "", false
		}
		node := gemRequirementNode(item.Content[1])
		if node == nil || node.Kind != yaml.MappingNode || node.Tag != "!ruby/object:Gem::Version" {
			return "", false
		}
		version := gemScalar(gemRequirementNode(gemField(node, "version")))
		if len(version) > 128 || !archiveGemRequirementVersion.MatchString(version) ||
			result.Len()+len(separator)+len(operator)+1+len(version) > 1024 {
			return "", false
		}
		result.WriteString(separator)
		result.WriteString(operator)
		result.WriteByte(' ')
		result.WriteString(version)
		separator = ", "
	}
	return result.String(), true
}

func parseGemMetadata(data []byte, owner *model.Component, member string, doc *model.Document) (name, version, platform, source, homepage string, hasDependencies, ok bool) {
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil || len(document.Content) != 1 {
		return "", "", "", "", "", false, false
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return "", "", "", "", "", false, false
	}
	spec := document.Content[0]
	if spec.Kind != yaml.MappingNode || spec.Tag != "!ruby/object:Gem::Specification" {
		return "", "", "", "", "", false, false
	}
	name = gemScalar(gemField(spec, "name"))
	versionNode := gemField(spec, "version")
	if versionNode != nil {
		if versionNode.Kind == yaml.MappingNode && versionNode.Tag == "!ruby/object:Gem::Version" {
			version = gemScalar(gemField(versionNode, "version"))
		} else {
			version = gemScalar(versionNode)
		}
	}
	if name == "" || version == "" || len(name) > 256 || len(version) > 128 || strings.ContainsAny(name+version, " \\/:\t\r\n") || strings.TrimSpace(name) != name || strings.TrimSpace(version) != version {
		return "", "", "", "", "", false, false
	}
	platform = gemScalar(gemField(spec, "platform"))
	if platform == "ruby" {
		platform = ""
	}
	if strings.ContainsAny(platform, " \t\r\n") {
		return "", "", "", "", "", false, false
	}
	if dependencies := gemField(spec, "dependencies"); dependencies != nil {
		if dependencies.Kind != yaml.SequenceNode {
			return "", "", "", "", "", false, false
		}
		hasDependencies = len(dependencies.Content) > 0
		partial := false
		for _, dep := range dependencies.Content {
			name := gemScalar(gemField(dep, "name"))
			scope := strings.TrimPrefix(gemScalar(gemField(dep, "type")), ":")
			requirement, known := gemArchiveRequirement(dep)
			if !common.ArchiveRef(owner, model.ArchiveReference{Path: member, Kind: "declared", Ecosystem: "gem", Name: name, Requirement: requirement, Scope: scope}) || !known {
				partial = true
			}
		}
		if partial {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial"})
		}
	}
	if reqs := gemField(spec, "requirements"); reqs != nil && reqs.Kind == yaml.SequenceNode {
		partial := false
		for _, item := range reqs.Content {
			line := strings.TrimSpace(gemScalar(item))
			if !strings.HasPrefix(line, "jar ") && !strings.HasPrefix(line, "jar\t") {
				continue
			}
			fields := jarRequirement.FindStringSubmatch(line)
			if fields == nil || !common.ArchiveRef(owner, model.ArchiveReference{Path: member, Kind: "declared", Ecosystem: "maven", Name: fields[1] + ":" + fields[2], Requirement: fields[3], Scope: "jar"}) {
				partial = true
			}
		}
		if partial {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_inventory_partial", Scope: member})
		}
	}
	if values := gemField(spec, "metadata"); values != nil {
		if values.Kind != yaml.MappingNode {
			return "", "", "", "", "", false, false
		}
		source = gemScalar(gemField(values, "source_code_uri"))
	}
	homepage = gemScalar(gemField(spec, "homepage"))
	return name, version, platform, source, homepage, hasDependencies, true
}

func gemField(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	var result *yaml.Node
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			if result != nil {
				return nil
			}
			result = mapping.Content[i+1]
		}
	}
	return result
}

func gemScalar(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}
