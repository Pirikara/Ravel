// Package helm inventories chart dependency records without rendering templates.
package helm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	semver "github.com/Masterminds/semver/v3"
	packageurl "github.com/package-url/packageurl-go"
	"gopkg.in/yaml.v3"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const maxFileBytes = 8 << 20

var chartName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

type dependency struct {
	Name, Version, Repository, Alias, Condition string
	Tags                                        []string
}

type chartFile struct {
	APIVersion    string `yaml:"apiVersion"`
	Name, Version string
	Dependencies  []dependency
}

func Collect(file, project string) (model.Document, error) {
	var empty model.Document
	info, err := os.Stat(file)
	if err != nil {
		return empty, err
	}
	if !info.Mode().IsRegular() {
		return empty, errors.New("Helm input must be a regular file")
	}
	f, err := os.Open(file)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return empty, err
	}
	if len(data) > maxFileBytes {
		return empty, errors.New("Helm chart metadata exceeds size limit")
	}
	var in chartFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&in); err != nil {
		return empty, errors.New("invalid Helm chart YAML")
	}
	if decoder.Decode(new(yaml.Node)) != io.EOF {
		return empty, errors.New("expected one Helm chart document")
	}
	lock := filepath.Base(file) == "Chart.lock"
	source := common.NewEvidenceSource(file, "helm-chart", data)
	doc := common.NewDocument(file, project, "helm", data)
	if lock {
		if in.Dependencies == nil {
			return empty, errors.New("Chart.lock requires a dependencies list")
		}
	} else {
		if in.APIVersion != "v1" && in.APIVersion != "v2" || !chartName.MatchString(in.Name) {
			return empty, errors.New("unsupported Helm chart identity or API version")
		}
		if _, err := semver.NewVersion(in.Version); err != nil {
			return empty, errors.New("invalid Helm chart version")
		}
		ev := source.At("/version")
		ev.Method = "manifest-analysis"
		doc.Root = &model.ProjectIdentity{Name: in.Name, Version: in.Version, Evidence: ev}
		if in.APIVersion == "v1" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "declared_dependencies_unresolved", Name: "Helm v1 requirements.yaml"})
			common.Finalize(&doc)
			return doc, nil
		}
	}
	for i, dep := range in.Dependencies {
		if !chartName.MatchString(dep.Name) || dep.Alias != "" && !chartName.MatchString(dep.Alias) {
			return empty, fmt.Errorf("invalid chart name or alias at dependency %d", i)
		}
		pointer := fmt.Sprintf("/dependencies/%d", i)
		ev := source.At(pointer)
		if !lock {
			ev.Method = "manifest-analysis"
		}
		ref := "helm:" + common.ID(file+"\x00"+pointer)
		c := model.Component{ID: ref, Kind: "package", Name: dep.Name, Evidence: []model.Evidence{ev}}
		if dep.Alias != "" {
			c.Context = "alias=" + dep.Alias
		}
		var conditions []string
		if lock {
			// Helm's resolver drops activation conditions and tags from lock records.
			conditions = append(conditions, "selection=unresolved")
		}
		if _, err := semver.StrictNewVersion(strings.TrimPrefix(dep.Version, "v")); err == nil {
			c.Version = dep.Version
		} else {
			if _, err := semver.NewConstraint(dep.Version); err != nil {
				return empty, fmt.Errorf("invalid version constraint at dependency %d", i)
			}
			// Helm may retain a range even in Chart.lock for a vendored subchart.
			conditions = append(conditions, "version="+dep.Version)
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "version_unresolved", Name: dep.Name, Scope: pointer})
		}
		if c.Version != "" {
			c.PURL = packageurl.NewPackageURL("generic", "helm", dep.Name, c.Version, nil, "").ToString()
			c.PURLBasis = "ecosystem_inferred"
		}
		if dep.Condition != "" {
			conditions = append(conditions, "condition="+dep.Condition)
		}
		if len(dep.Tags) > 0 {
			conditions = append(conditions, "tags="+strings.Join(dep.Tags, ","))
		}
		doc.Components = append(doc.Components, c)
		doc.Edges = append(doc.Edges, model.Edge{From: "root", To: ref, Kind: "depends_on", Condition: strings.Join(conditions, ";"), Evidence: ev})
		origin := model.Origin{Occurrence: ref, Status: "declared", Evidence: ev}
		origin.Evidence.Pointer = pointer + "/repository"
		switch {
		case dep.Repository == "":
			origin.Kind = "local"
			origin.LocalPath = "charts/" + dep.Name
			origin.Evidence.Pointer = pointer
		case strings.HasPrefix(dep.Repository, "file://"):
			location := strings.TrimPrefix(dep.Repository, "file://")
			if location != "" && !strings.HasPrefix(location, "//") && !strings.ContainsAny(location, "@?#:\\\t\r\n\x00") {
				origin.Kind = "local"
				origin.LocalPath = location
			}
		case strings.HasPrefix(dep.Repository, "@"), strings.HasPrefix(dep.Repository, "alias:"):
			alias := strings.TrimPrefix(strings.TrimPrefix(dep.Repository, "@"), "alias:")
			if chartName.MatchString(alias) {
				origin.Kind = "registry_identity"
				origin.Target = alias
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "registry_url_unresolved", Name: dep.Name, Scope: pointer})
			}
		case strings.HasPrefix(dep.Repository, "https://"), strings.HasPrefix(dep.Repository, "http://"), strings.HasPrefix(dep.Repository, "oci://"):
			origin.Kind = "declared_registry"
			origin.SafeURL = dep.Repository
			origin.SafeURL = common.CleanOriginURL(origin, c)
			if origin.SafeURL == "" {
				origin.Kind = ""
			}
		}
		if origin.Kind == "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "registry_url_unresolved", Name: dep.Name, Scope: pointer})
		} else {
			doc.Origins = append(doc.Origins, origin)
		}
	}
	if len(in.Dependencies) > 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "transitive_graph_unavailable", Name: "Helm chart dependencies"}, model.Issue{Code: "target_conditions_unresolved", Name: "Helm values"})
	}
	common.Finalize(&doc)
	return doc, nil
}
