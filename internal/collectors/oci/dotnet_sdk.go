package oci

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"
)

var dotnetSDKCommit = regexp.MustCompile("^[0-9a-fA-F]{40}$")

func isDotnetSDKFile(name, leaf string) bool {
	if path.Base(name) != leaf {
		return false
	}
	dir := path.Dir(name)
	switch path.Dir(dir) {
	case "usr/share/dotnet/sdk", "usr/lib/dotnet/sdk", "usr/local/share/dotnet/sdk", "opt/dotnet/sdk":
		return semver.IsValid("v" + path.Base(dir))
	}
	return false
}

type dotnetLayerBudget struct {
	assembly, sdk int64
}

func (budget *dotnetLayerBudget) reserve(name string, size int64) bool {
	if size <= budget.assembly {
		budget.assembly -= size
		return true
	}
	if size <= budget.sdk && isDotnetSDKFile(name, "dotnet.dll") {
		budget.sdk -= size
		return true
	}
	return false
}

func collectDotnetSDKs(doc *model.Document, files map[string]imageSystemFile, assemblies map[string]dotnetAssemblyState) {
	var names []string
	for name := range files {
		if isDotnetSDKFile(name, ".version") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		file := files[name]
		dir := path.Dir(name)
		version := path.Base(dir)
		dll := path.Join(dir, "dotnet.dll")
		cli := assemblies[dll]
		lines := strings.Split(strings.ReplaceAll(string(file.data), "\r\n", "\n"), "\n")
		if file.status != "" || cli.status != "" || cli.digest == "" || cli.name != "dotnet" || len(lines) < 2 || !dotnetSDKCommit.MatchString(lines[0]) || lines[1] != version {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "dotnet_sdk_installation_unverified", Name: dir})
			continue
		}
		sum := sha256.Sum256(file.data)
		ev := model.Evidence{Collector: "dotnet-sdk-version", InputPath: "oci:" + file.layer + "!/" + name, InputDigest: "sha256:" + hex.EncodeToString(sum[:]), Line: 2, Method: "sdk-version-file"}
		marker := model.Evidence{Collector: "dotnet-managed-assembly", InputPath: "oci:" + cli.layer + "!/" + dll, InputDigest: cli.digest, Method: "managed-sdk-entrypoint"}
		id := "dotnet-sdk:" + common.ID(ev.InputPath+"\x00"+version)
		doc.Components = append(doc.Components, model.Component{ID: id, Kind: "application", Name: "dotnet-sdk", Version: version,
			PURL: packageurl.NewPackageURL("generic", "", "dotnet-sdk", version, nil, "").ToString(), Context: "location=/" + dir + ";toolchain=dotnet-sdk", Evidence: []model.Evidence{ev, marker}})
		doc.Edges = append(doc.Edges, model.Edge{From: "root", To: id, Kind: "installed", Evidence: ev})
	}
}
