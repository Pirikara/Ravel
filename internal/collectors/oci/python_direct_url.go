package oci

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

func collectImagePythonDirectURLs(doc *model.Document, files map[string]imageProjectFile) {
	resolved := map[string]bool{}
	for i := range doc.Components {
		c := &doc.Components[i]
		if installedImageEcosystem(*c) != "pypi" {
			continue
		}
		metadata := installedImagePath(*c)
		if !strings.HasSuffix(metadata, ".dist-info/METADATA") {
			continue
		}
		name := path.Join(path.Dir(metadata), "direct_url.json")
		state, found := files[name]
		if !found {
			continue
		}
		issue := func(code string) {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: c.Name, Scope: name})
		}
		if state.status != "" || len(state.data) > common.MaxPythonDirectURLBytes {
			issue("python_direct_url_invalid")
			continue
		}
		hash := sha256.Sum256(state.data)
		evidence := model.Evidence{Collector: "python-direct-url", InputPath: "oci:" + state.layer + "!/" + name, InputDigest: "sha256:" + hex.EncodeToString(hash[:]), Method: "installed-source-record", Pointer: "/url"}
		origin, code := common.PythonDirectURL(state.data, c.ID, evidence)
		if code != "" {
			issue(code)
			continue
		}
		c.Evidence = append(c.Evidence, origin.Evidence)
		doc.Origins = append(doc.Origins, origin)
		resolved[c.ID] = true
		issue("installed_distribution_origin_unverified")
	}
	issues := doc.Coverage.Issues[:0]
	for _, issue := range doc.Coverage.Issues {
		if issue.Code != "distribution_source_unavailable" || !resolved[issue.Scope] {
			issues = append(issues, issue)
		}
	}
	doc.Coverage.Issues = issues
}
