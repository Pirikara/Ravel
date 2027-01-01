package gradle

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const maxModuleMetadataBytes = 8 << 20

type moduleMetadata struct {
	FormatVersion string `json:"formatVersion"`
	Component     struct{ Group, Module, Version string }
	Variants      []struct {
		Name         string
		Dependencies []struct {
			Group, Module string
			Version       struct {
				Strictly, Requires string
				Rejects            []string
			}
		}
	}
}

var gradleMetadataToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func IsModuleMetadataName(name string) bool {
	return filepath.Ext(name) == ".module"
}

func readModuleMetadata(file string) ([]byte, moduleMetadata, error) {
	var metadata moduleMetadata
	root, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return nil, metadata, err
	}
	defer root.Close()
	data, err := common.ReadLocalInput(root, filepath.Base(file), maxModuleMetadataBytes)
	if err != nil {
		return nil, metadata, err
	}
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, metadata, fmt.Errorf("invalid Gradle module metadata: %w", err)
	}
	return data, metadata, nil
}

// An extension alone is insufficient for discovery. Other ecosystems also
// use .module files.
func IsModuleMetadata(file string) bool {
	if !IsModuleMetadataName(file) {
		return false
	}
	_, metadata, err := readModuleMetadata(file)
	return err == nil && metadata.FormatVersion != "" && metadata.Component.Group != "" && metadata.Component.Module != ""
}

// Module metadata records published variant declarations and constraints.
// Constraint-only entries never introduce a dependency or package.
func CollectModuleMetadata(file, project string) (model.Document, error) {
	data, metadata, err := readModuleMetadata(file)
	if err != nil {
		return model.Document{}, err
	}
	published := metadata.Component
	if metadata.FormatVersion != "1.1" || len(metadata.Variants) == 0 || !gradleMetadataToken.MatchString(published.Group) ||
		!gradleMetadataToken.MatchString(published.Module) || !gradleMetadataToken.MatchString(published.Version) {
		return model.Document{}, fmt.Errorf("invalid or unsupported Gradle module metadata identity")
	}
	doc := common.NewDocument(file, project, "gradle", data)
	source := common.NewEvidenceSource(file, "gradle-module-metadata", data)
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "transitive_graph_unavailable"})
	byCoordinate := map[string]int{}
	add := func(group, name, version string, evidence model.Evidence) string {
		key := group + ":" + name + "@" + version
		if index, ok := byCoordinate[key]; ok {
			doc.Components[index].Evidence = append(doc.Components[index].Evidence, evidence)
			return doc.Components[index].ID
		}
		ref := "gradle-module:" + common.ID(key)
		byCoordinate[key] = len(doc.Components)
		doc.Components = append(doc.Components, model.Component{
			ID: ref, Kind: "package", Name: group + ":" + name, Version: version, Evidence: []model.Evidence{evidence},
			PURL: packageurl.NewPackageURL("maven", group, name, version, nil, "").ToString(), PURLBasis: "ecosystem_inferred",
		})
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: group + ":" + name})
		return ref
	}
	publisher := add(published.Group, published.Module, published.Version, source.At("/component"))
	variants := map[string]bool{}
	count := 0
	for i, variant := range metadata.Variants {
		if !gradleMetadataToken.MatchString(variant.Name) || variants[variant.Name] {
			return model.Document{}, fmt.Errorf("invalid or duplicate Gradle module variant")
		}
		variants[variant.Name] = true
		for j, dep := range variant.Dependencies {
			count++
			if count > 10000 {
				return model.Document{}, fmt.Errorf("Gradle module metadata dependency limit exceeded")
			}
			if !gradleMetadataToken.MatchString(dep.Group) || !gradleMetadataToken.MatchString(dep.Module) {
				return model.Document{}, fmt.Errorf("invalid Gradle module dependency identity")
			}
			v := dep.Version
			release := ""
			if gradleMetadataToken.MatchString(v.Strictly) && !strings.HasPrefix(v.Strictly, "latest.") &&
				(v.Requires == "" || v.Requires == v.Strictly) && len(v.Rejects) == 0 {
				release = v.Strictly
			}
			ev := source.At(fmt.Sprintf("/variants/%d/dependencies/%d", i, j))
			ev.Method = "manifest-declaration"
			to := add(dep.Group, dep.Module, release, ev)
			if release == "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "version_unresolved", Name: dep.Group + ":" + dep.Module})
			}
			if publisher != to {
				doc.Edges = append(doc.Edges, model.Edge{From: publisher, To: to, Kind: "depends_on", Condition: "variant=" + variant.Name, Evidence: ev})
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: variant.Name})
			}
		}
	}
	common.Finalize(&doc)
	return doc, nil
}
