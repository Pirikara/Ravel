package gomod

import (
	"fmt"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// addMainModule records the module named by go.mod as a project component.
// A source checkout has no module version unless one is supplied separately.
func addMainModule(doc *model.Document, manifest *modfile.File, file string, data []byte) (string, error) {
	if manifest.Module == nil || module.CheckImportPath(manifest.Module.Mod.Path) != nil {
		return "", fmt.Errorf("go.mod has no valid module directive")
	}
	evidence := common.Evidence(file, "go-manifest", "/module", data)
	evidence.Method = "manifest-analysis"
	return recordMainModule(doc, manifest.Module.Mod.Path, evidence), nil
}

func recordMainModule(doc *model.Document, path string, evidence model.Evidence) string {
	ref := "go-main:" + common.ID(path)
	identity := common.GoMainModulePURL(path)
	common.RecordGoPURLCompatibility(doc, path, identity, evidence)
	doc.Components = append(doc.Components, model.Component{
		ID: ref, Kind: "application", Name: path,
		PURL: identity, Evidence: []model.Evidence{evidence},
	})
	doc.Edges = append(doc.Edges, model.Edge{From: "root", To: ref, Kind: "project", Evidence: evidence})
	return ref
}
