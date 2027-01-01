package nuget

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

const (
	cacheMarker     = ".nupkg.metadata"
	maxCacheMarker  = 64 << 10
	maxCacheEntries = 10000
)

func IsPackageCache(path string) bool {
	return filepath.Base(path) == "packages" && filepath.Base(filepath.Dir(path)) == ".nuget"
}

// PackageCache locates a conventional cache under the supplied project.
func PackageCache(dir string) string {
	candidate := dir
	if !IsPackageCache(candidate) {
		candidate = filepath.Join(dir, ".nuget", "packages")
	}
	for _, path := range []string{filepath.Dir(candidate), candidate} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return ""
		}
	}
	return candidate
}

type packageCacheMetadata struct {
	Version     int
	ContentHash string
	Source      string
}

// CollectCache observes locally recorded package and feed metadata. It never
// contacts the named feed or treats the cache marker as an archive checksum.
func CollectCache(cache, project string) (model.Document, error) {
	if !IsPackageCache(cache) || PackageCache(cache) == "" {
		return model.Document{}, fmt.Errorf("NuGet cache requires a local .nuget/packages directory")
	}
	root, err := os.OpenRoot(cache)
	if err != nil {
		return model.Document{}, err
	}
	defer root.Close()
	doc := common.NewDocument(cache, project, "nuget-cache", nil)
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "transitive_graph_unavailable"})
	budget := maxCacheEntries
	packages, err := cacheEntries(root, ".", &budget)
	if err != nil {
		return model.Document{}, err
	}
	for _, pkg := range packages {
		name := pkg.Name()
		if !pkg.IsDir() || !configID.MatchString(name) || name != strings.ToLower(name) {
			continue
		}
		versions, err := cacheEntries(root, name, &budget)
		if err != nil {
			return model.Document{}, err
		}
		for _, item := range versions {
			version := item.Name()
			if !item.IsDir() || !projectVersion.MatchString(version) || strings.Contains(version, "+") || version != strings.ToLower(version) {
				continue
			}
			relative := filepath.Join(name, version)
			marker := filepath.Join(relative, cacheMarker)
			if _, err := root.Lstat(marker); os.IsNotExist(err) {
				continue // NuGet writes the marker after the package has been extracted.
			}
			if !readCachePackage(&doc, root, cache, relative, name, version) {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "nuget_cache_record_invalid", Name: name, Scope: version})
			}
		}
	}
	if len(doc.Components) == 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "nuget_cache_inventory_unavailable"})
	}
	common.Finalize(&doc)
	return doc, nil
}

func cacheEntries(root *os.Root, directory string, budget *int) ([]os.DirEntry, error) {
	file, err := root.Open(directory)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	children, err := file.ReadDir(*budget + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	*budget -= len(children)
	if *budget < 0 {
		return nil, fmt.Errorf("NuGet cache directory entry limit exceeded")
	}
	slices.SortFunc(children, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return children, nil
}

func readCachePackage(doc *model.Document, root *os.Root, cache, relative, name, version string) bool {
	marker := filepath.Join(relative, cacheMarker)
	manifest := filepath.Join(relative, name+".nuspec")
	doc.Sources = append(doc.Sources, filepath.Join(cache, marker), filepath.Join(cache, manifest))
	metadata, err := common.ReadLocalInput(root, marker, maxCacheMarker)
	if err != nil {
		return false
	}
	var record packageCacheMetadata
	if json.Unmarshal(metadata, &record) != nil || record.Version != 1 && record.Version != 2 {
		return false
	}
	hash, err := base64.StdEncoding.DecodeString(record.ContentHash)
	if err != nil || len(hash) != 64 {
		return false
	}
	data, err := common.ReadLocalInput(root, manifest, maxNuspecBytes)
	if err != nil {
		return false
	}
	var spec nuspec
	if xml.Unmarshal(data, &spec) != nil {
		return false
	}
	id := strings.TrimSpace(spec.Metadata.ID)
	if !strings.EqualFold(id, name) || !cacheVersionMatches(strings.TrimSpace(spec.Metadata.Version), version) {
		return false
	}
	folderEvidence := common.NewEvidenceSource(filepath.Join(cache, marker), "nuget-cache", metadata)
	markerEvidence := folderEvidence.At("")
	markerEvidence.Method = "installed-metadata"
	ev := common.Evidence(filepath.Join(cache, manifest), "nuget-cache", "/package/metadata", data)
	ev.Method = "installed-metadata"
	ref := "nuget-cache:" + common.ID(cache+"\x00"+name+"\x00"+version)
	doc.Components = append(doc.Components, model.Component{
		ID: ref, Kind: "package", Name: id, Version: version,
		PURL: packageurl.NewPackageURL("nuget", "", name, version, nil, "").ToString(), PURLBasis: "ecosystem_inferred",
		Evidence: []model.Evidence{ev, markerEvidence},
	})
	origin := ""
	if record.Version == 2 {
		origin = safeurl.Clean(record.Source)
	}
	if strings.HasPrefix(origin, "https://") || strings.HasPrefix(origin, "http://") {
		source := folderEvidence.At("/source")
		source.Method = "installed-metadata"
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: ref, Kind: "declared_registry", SafeURL: origin,
			Status: "recorded_in_install_metadata", Evidence: source})
	} else {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "missing_source", Name: name})
	}
	return true
}

func cacheVersionMatches(declared, recorded string) bool {
	if !projectVersion.MatchString(declared) {
		return false
	}
	base, _, _ := strings.Cut(declared, "+")
	declaredRelease, declaredPre, _ := strings.Cut(base, "-")
	recordedRelease, recordedPre, _ := strings.Cut(recorded, "-")
	a, okA := numericRelease(declaredRelease)
	b, okB := numericRelease(recordedRelease)
	return okA && okB && a == b && strings.EqualFold(declaredPre, recordedPre)
}
