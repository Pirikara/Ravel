package oci

import (
	"errors"
	"path"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/python"
	"github.com/Pirikara/Ravel/internal/model"
)

// setuptools keeps some distribution metadata inside its private _vendor
// directory. Those distributions are embedded code, not independently
// installed packages in the interpreter's site-packages directory.
func isSetuptoolsVendorMetadataPath(name string) bool {
	if path.Clean(name) != name || strings.HasPrefix(name, "/") {
		return false
	}
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == ".." || part == "." || part == "" {
			return false
		}
	}
	n := len(parts)
	if n < 5 || parts[n-1] != "METADATA" || parts[n-3] != "_vendor" || parts[n-4] != "setuptools" || parts[n-5] != "site-packages" && parts[n-5] != "dist-packages" {
		return false
	}
	return python.IsInstalledMetadataPath(path.Join(strings.Join(parts[:n-4], "/"), parts[n-2], "METADATA"))
}

func collectSetuptoolsVendor(data []byte, source, project, filename, setuptoolsID string) (model.Document, error) {
	if !isSetuptoolsVendorMetadataPath(filename) {
		return model.Document{}, errors.New("invalid setuptools vendor metadata path")
	}
	return collectPythonVendor(data, source, project, filename, "setuptools", setuptoolsID, model.Evidence{})
}

func collectPythonVendor(data []byte, source, project, filename, owner, ownerID string, record model.Evidence) (model.Document, error) {
	vendorDir := path.Dir(path.Dir(filename))
	// Reuse the normal dist-info identity checks without putting this
	// distribution into the interpreter's dependency resolution scope.
	synthetic := path.Join("site-packages", path.Base(path.Dir(filename)), "METADATA")
	installed, err := python.CollectInstalledMetadata(data, source, project, synthetic)
	if err != nil {
		return model.Document{}, err
	}
	component := installed.Components[0]
	component.ID = "python-vendor:" + common.ID(filename+"\x00"+component.Name+"\x00"+component.Version)
	component.Context = "location=/" + vendorDir + ";vendor=" + owner
	component.Evidence[0].Collector = "python-vendor-dist-info"
	component.Evidence[0].Method = "vendored-metadata"
	for i := range component.Licenses {
		for j := range component.Licenses[i].Evidence {
			component.Licenses[i].Evidence[j].Collector = "python-vendor-dist-info"
			component.Licenses[i].Evidence[j].Method = "vendored-metadata"
		}
	}
	doc := common.NewDocument(source, project, "python-vendor", nil)
	doc.Components = append(doc.Components, component)
	for _, repository := range installed.Development {
		repository.Occurrence = component.ID
		repository.Evidence.Collector = "python-vendor-dist-info"
		repository.Evidence.Method = "vendored-metadata"
		doc.Development = append(doc.Development, repository)
	}
	for _, issue := range installed.Coverage.Issues {
		if strings.Contains(issue.Code, "development") {
			issue.Scope = component.ID
			doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
		}
	}
	from, kind := ownerID, "embedded"
	if from == "" {
		from, kind = "root", "installed"
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "setuptools_vendor_parent_unresolved", Name: filename})
	}
	evidence := component.Evidence[0]
	prefix := "setuptools_vendor_"
	if record.InputPath != "" {
		evidence = record
		prefix = "python_vendor_"
	}
	doc.Edges = append(doc.Edges, model.Edge{From: from, To: component.ID, Kind: kind, Evidence: evidence})
	doc.Coverage.Issues = append(doc.Coverage.Issues,
		model.Issue{Code: prefix + "graph_unavailable", Name: filename},
		model.Issue{Code: prefix + "origin_unavailable", Name: filename},
	)
	common.Finalize(&doc)
	return doc, nil
}
