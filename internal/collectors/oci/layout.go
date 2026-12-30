package oci

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/apk"
	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/composer"
	"github.com/Pirikara/Ravel/internal/collectors/conda"
	"github.com/Pirikara/Ravel/internal/collectors/dpkg"
	"github.com/Pirikara/Ravel/internal/collectors/javaarchive"
	"github.com/Pirikara/Ravel/internal/collectors/npm"
	"github.com/Pirikara/Ravel/internal/collectors/nuget"
	"github.com/Pirikara/Ravel/internal/collectors/python"
	"github.com/Pirikara/Ravel/internal/collectors/rpm"
	"github.com/Pirikara/Ravel/internal/collectors/wordpress"
	"github.com/Pirikara/Ravel/internal/model"
)

const (
	maxMetadataBytes                   = 8 << 20
	maxDatabaseBytes                   = 128 << 20
	maxLayerBytes                      = 2 << 30
	maxExpandedLayer                   = 4 << 30
	maxLayerEntries                    = 1000000
	maxImageLayers                     = 128
	maxPythonMetadataFiles             = 2000
	maxPythonMetadataTotal             = 128 << 20
	maxPythonEggRequirementsTotal      = 8 << 20
	maxPythonEggRequirementsLinesTotal = 100000
	maxComposerInstalledFiles          = 100
	maxComposerInstalledTotal          = 64 << 20
	maxCondaMetadataFiles              = 10000
	maxCondaMetadataTotal              = 64 << 20
	maxDotnetDepsFiles                 = 500
	maxDotnetDepsTotal                 = 64 << 20
	maxNodeMetadataFiles               = 20000
	maxNodeMetadataTotal               = 128 << 20
	maxNodePackageLinks                = 20000
	maxNodePackagePaths                = maxNodeMetadataFiles + maxNodePackageLinks
	maxJavaArchiveFiles                = 1000
	maxJavaArchiveTotal                = 256 << 20
	manifestMediaType                  = "application/vnd.oci.image.manifest.v1+json"
	indexMediaType                     = "application/vnd.oci.image.index.v1+json"
	configMediaType                    = "application/vnd.oci.image.config.v1+json"
	dockerManifestType                 = "application/vnd.docker.distribution.manifest.v2+json"
	dockerIndexType                    = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerConfigType                   = "application/vnd.docker.container.image.v1+json"
	dockerPlainLayerType               = "application/vnd.docker.image.rootfs.diff.tar"
	dockerGzipLayerType                = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	dockerForeignLayerType             = "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"
	plainLayerType                     = "application/vnd.oci.image.layer.v1.tar"
	gzipLayerType                      = "application/vnd.oci.image.layer.v1.tar+gzip"
	zstdLayerType                      = "application/vnd.oci.image.layer.v1.tar+zstd"
	plainNonDistType                   = "application/vnd.oci.image.layer.nondistributable.v1.tar"
	gzipNonDistType                    = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
	zstdNonDistType                    = "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
	statusPath                         = "var/lib/dpkg/status"
	etcOSReleasePath                   = "etc/os-release"
	usrOSReleasePath                   = "usr/lib/os-release"
	maxOSReleaseBytes                  = 64 << 10
)

var databasePaths = append(append([]string{statusPath}, apk.DatabasePaths...), rpm.DatabasePaths...)
var rpmWALPaths = []string{
	"usr/lib/sysimage/rpm/rpmdb.sqlite-wal", "var/lib/rpm/rpmdb.sqlite-wal", "usr/share/rpm/rpmdb.sqlite-wal",
}
var trackedDatabasePaths = append(append([]string{}, databasePaths...), rpmWALPaths...)
var osReleasePaths = []string{etcOSReleasePath, usrOSReleasePath}

var (
	sha256Digest     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platformName     = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+(?:/[a-z0-9._-]+)?$`)
	osReleaseVersion = regexp.MustCompile(`^[0-9][A-Za-z0-9._-]*$`)
)

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	} `json:"platform,omitempty"`
}

type imageIndex struct {
	SchemaVersion int          `json:"schemaVersion"`
	Manifests     []descriptor `json:"manifests"`
}

type imageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

type imageConfig struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant"`
	Config       struct {
		Env []string `json:"Env"`
	} `json:"config"`
	RootFS struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

type imageChoice struct {
	manifestDigest string
	config         imageConfig
	configDigest   string
	layers         []descriptor
}

type javaArchiveState struct {
	data   []byte
	layer  string
	status string
}

type pythonEggRequirementsState struct {
	data   []byte
	layer  string
	status string
	lines  int
}

type composerInstalledState struct {
	data   []byte
	layer  string
	status string
}

type condaMetadataState struct {
	data   []byte
	layer  string
	status string
}

type dotnetDepsState struct {
	data   []byte
	layer  string
	status string
}

// Collect reads an OCI image layout directory. It reconstructs the final
// installed package databases across layers without extracting image files.
func Collect(layout, project, requestedPlatform string) (model.Document, error) {
	return CollectWithCache(layout, project, requestedPlatform, nil)
}

// CollectWithCache retains local blob verification on a cache hit, while
// avoiding layer decompression and package analysis for unchanged content.
func CollectWithCache(layout, project, requestedPlatform string, cache *AnalysisCache) (model.Document, error) {
	if requestedPlatform != "" && !platformName.MatchString(requestedPlatform) {
		return model.Document{}, errors.New("invalid OCI platform; use os/architecture[/variant]")
	}
	layoutPath := filepath.Join(layout, "oci-layout")
	indexPath := filepath.Join(layout, "index.json")
	layoutData, err := readLocalMetadata(layoutPath)
	if err != nil {
		return model.Document{}, err
	}
	var header struct {
		ImageLayoutVersion string `json:"imageLayoutVersion"`
	}
	if err := json.Unmarshal(layoutData, &header); err != nil || header.ImageLayoutVersion != "1.0.0" && header.ImageLayoutVersion != "1.1.0" {
		return model.Document{}, errors.New("unsupported OCI image layout version")
	}
	indexData, err := readLocalMetadata(indexPath)
	if err != nil {
		return model.Document{}, err
	}
	var index imageIndex
	if err := json.Unmarshal(indexData, &index); err != nil || index.SchemaVersion != 2 {
		return model.Document{}, errors.New("invalid OCI image index")
	}
	var manifests []descriptor
	sources := []string{layoutPath, indexPath}
	seen := map[string]bool{}
	for _, item := range index.Manifests {
		if err := collectManifests(layout, item, requestedPlatform, 0, seen, &manifests, &sources); err != nil {
			return model.Document{}, err
		}
	}
	if len(manifests) == 0 {
		if requestedPlatform != "" {
			return model.Document{}, fmt.Errorf("OCI image has no manifest for platform %s", requestedPlatform)
		}
		return model.Document{}, errors.New("OCI layout has no image manifest")
	}
	if requestedPlatform == "" && len(manifests) > 1 {
		return model.Document{}, errors.New("OCI layout has multiple images; select --platform os/architecture[/variant]")
	}
	var choices []imageChoice
	for _, item := range manifests {
		manifestData, manifestPath, err := readBlob(layout, item, maxMetadataBytes)
		if err != nil {
			return model.Document{}, err
		}
		sources = append(sources, manifestPath)
		var manifest imageManifest
		if err := json.Unmarshal(manifestData, &manifest); err != nil || manifest.SchemaVersion != 2 || manifest.Config.MediaType != configMediaType && manifest.Config.MediaType != dockerConfigType || len(manifest.Layers) > maxImageLayers {
			return model.Document{}, errors.New("invalid OCI image manifest")
		}
		configData, configPath, err := readBlob(layout, manifest.Config, maxMetadataBytes)
		if err != nil {
			return model.Document{}, err
		}
		sources = append(sources, configPath)
		var config imageConfig
		if err := json.Unmarshal(configData, &config); err != nil || config.OS == "" || config.Architecture == "" || config.RootFS.Type != "layers" || len(config.RootFS.DiffIDs) != len(manifest.Layers) {
			return model.Document{}, errors.New("invalid OCI image config")
		}
		platform := config.OS + "/" + config.Architecture
		if config.Variant != "" {
			platform += "/" + config.Variant
		}
		if requestedPlatform == "" || matchesPlatform(requestedPlatform, platform) {
			choices = append(choices, imageChoice{
				manifestDigest: item.Digest, config: config,
				configDigest: manifest.Config.Digest, layers: manifest.Layers,
			})
		}
	}
	if len(choices) != 1 {
		if len(choices) == 0 {
			return model.Document{}, fmt.Errorf("OCI image has no manifest for platform %s", requestedPlatform)
		}
		return model.Document{}, errors.New("OCI platform selects multiple images; choose a single-image layout")
	}
	choice := choices[0]
	h := sha256.New()
	_, _ = h.Write(layoutData)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(indexData)
	_, _ = h.Write([]byte(choice.configDigest))
	entry := cache.entry("layout", hex.EncodeToString(h.Sum(nil)), project, requestedPlatform, layout)
	if doc, ok := entry.load(); ok {
		if err := verifyCachedLayers(layout, choice.layers); err != nil {
			return model.Document{}, err
		}
		entry.hit()
		return doc, nil
	}
	doc, err := collectImageChoice(layout, project, sources, choice)
	if err == nil {
		// Publish the ordered chain only after every blob and DiffID checked out.
		// A layer path identifies the stored blob, its digest the expanded bytes.
		doc.InputSnapshots = []model.InputSnapshot{
			{Kind: "oci-manifest", Path: "oci:manifest", Digest: choice.manifestDigest},
			{Kind: "oci-config", Path: "oci:config", Digest: choice.configDigest},
		}
		for i, layer := range choice.layers {
			doc.InputSnapshots = append(doc.InputSnapshots, model.InputSnapshot{
				Kind: "oci-layer", Path: "oci:" + layer.Digest, Digest: choice.config.RootFS.DiffIDs[i],
			})
		}
		entry.store(doc)
	}
	return doc, err
}

type databaseState struct {
	data  []byte
	layer string
}

func collectImageChoice(layout, project string, sources []string, choice imageChoice) (model.Document, error) {
	var err error
	var rLibraryRoots []rLibraryRoot
	var rLibraryIssues []model.Issue
	var startupPaths map[string]string
	if choice.config.OS == "linux" {
		rLibraryRoots, rLibraryIssues = installedRLibraryRoots(choice.config.Config.Env)
		var startupIssues []model.Issue
		startupPaths, startupIssues = rStartupPaths(choice.config.Config.Env)
		rLibraryIssues = append(rLibraryIssues, startupIssues...)
	}
	databases := map[string]databaseState{}
	osReleases := map[string]osReleaseState{}
	dpkgLists := map[string]dpkgFileListState{}
	dpkgNodeListLimited := false
	dpkgELFLimited := false
	pythonMetadata := map[string]databaseState{}
	setuptoolsVendor := map[string]databaseState{}
	pythonBundles := map[string]databaseState{}
	var bundleLimited bool
	pythonEggRequirements := map[string]pythonEggRequirementsState{}
	pythonEggRequirementsBytes := 0
	pythonEggRequirementsLines := 0
	composerInstalled := map[string]composerInstalledState{}
	condaMetadata := map[string]condaMetadataState{}
	composerPackageManifests := map[string]composerPackageManifestState{}
	composerPackageLimited := false
	dotnetDeps := map[string]dotnetDepsState{}
	dotnetAssemblies := map[string]dotnetAssemblyState{}
	dotnetAssemblyLimited := false
	pipVendor := map[string]databaseState{}
	nodeMetadata := map[string]databaseState{}
	nodePackageLinks := map[string]string{}
	nodePackagePaths := map[string]struct{}{}
	rubySpecs := map[string]databaseState{}
	rDescriptions := map[string]databaseState{}
	wordpressHeaders := map[string]databaseState{}
	projectFiles := map[string]imageProjectFile{}
	systemFiles := map[string]imageSystemFile{}
	systemBytes, systemLimited := 0, false
	projectBudgets := newImageProjectBudgets()
	projectLimited := false
	var omittedGradle omittedGradleLocks
	rStartupFiles := map[string]databaseState{}
	javaArchives := map[string]javaArchiveState{}
	elfBinaries := map[string]elfBinaryState{}
	usrAliases := map[string]bool{}
	goScanLimited := false
	rustBinaries := map[string]rustAuditableState{}
	rustScanLimited := false
	var bunBinary *bunBinaryState
	denoBinaries := map[string]denoBinaryState{}
	var httpdBinary *httpdBinaryState
	var haproxyBinary *haproxyBinaryState
	var memcachedBinary *memcachedBinaryState
	var micromambaBinary *micromambaBinaryState
	var phpCLIBinary *phpCLIBinaryState
	var phpFPMBinary *phpFPMBinaryState
	var postgresBinary *postgresBinaryState
	var redisBinary *redisBinaryState
	pythonRuntimes := map[string]pythonRuntimeState{}
	pythonRuntimeLimited := false
	rubyRuntimes := map[string]rubyRuntimeState{}
	rubyRuntimeLimited := false
	rubyPlatformConfigs := map[string]rubyPlatformConfigState{}
	nodeRuntimeBinaries := make(map[string]nodeRuntimeBinaryState)
	var nodeRuntimeHeader *nodeRuntimeHeaderState
	for i, layer := range choice.layers {
		relevantPaths := map[string]bool{}
		markProjectPath := func(name string) {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range usrAliases {
			relevantPaths[name] = true
		}
		for name := range systemFiles {
			markProjectPath(name)
		}
		for name := range omittedGradle.names {
			markProjectPath(name)
		}
		for name := range projectFiles {
			markProjectPath(name)
		}
		for _, name := range startupPaths {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for _, name := range []string{nodeRuntimeBinaryPath, distrolessNodeBinaryPath, nodeRuntimeHeaderPath, bunBinaryPath, httpdBinaryPath, haproxyBinaryPath, memcachedBinaryPath, micromambaBinaryPath, phpCLIBinaryPath, phpFPMBinaryPath, postgresBinaryPath, redisBinaryPath} {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range denoBinaries {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for _, metadata := range []map[string]databaseState{pythonMetadata, setuptoolsVendor, pythonBundles, pipVendor, nodeMetadata, rubySpecs, rDescriptions, wordpressHeaders} {
			for name := range metadata {
				for current := name; ; current = path.Dir(current) {
					relevantPaths[current] = true
					if current == "." {
						break
					}
				}
			}
		}
		for name := range dpkgLists {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range pythonEggRequirements {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range composerInstalled {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range condaMetadata {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range composerPackageManifests {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range dotnetDeps {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range dotnetAssemblies {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range nodePackageLinks {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range nodePackagePaths {
			markProjectPath(name)
		}
		for name := range javaArchives {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range elfBinaries {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range rustBinaries {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range pythonRuntimes {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range rubyRuntimes {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		for name := range rubyPlatformConfigs {
			for current := name; ; current = path.Dir(current) {
				relevantPaths[current] = true
				if current == "." {
					break
				}
			}
		}
		change, blobPath, err := scanLayer(layout, layer, choice.config.RootFS.DiffIDs[i], relevantPaths, nodePackageLinks, project, choice.config.Architecture, rLibraryRoots, startupPaths)
		if err != nil {
			return model.Document{}, fmt.Errorf("OCI layer %d: %w", i, err)
		}
		sources = append(sources, blobPath)
		for name, update := range change.files {
			if update.deleted {
				delete(databases, name)
			}
			if update.present {
				databases[name] = databaseState{data: update.data, layer: layer.Digest}
			}
		}
		for name, update := range change.osReleases {
			if update.deleted {
				delete(osReleases, name)
			}
			if update.present {
				osReleases[name] = osReleaseState{data: update.data, link: update.link, layer: layer.Digest}
			}
		}
		// Replacing a file with a directory removes that exact file.
		// A directory metadata update leaves the children intact.
		for _, name := range change.directoryEntries {
			delete(pythonBundles, name)
			delete(pythonMetadata, name)
			delete(setuptoolsVendor, name)
			delete(pipVendor, name)
			delete(dpkgLists, name)
			delete(elfBinaries, name)
			delete(rustBinaries, name)
			delete(denoBinaries, name)
		}
		for _, removed := range change.whiteouts {
			if removed == "." {
				clear(usrAliases)
			} else {
				delete(usrAliases, removed)
			}
			for name, state := range systemFiles {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					systemBytes -= len(state.data)
					delete(systemFiles, name)
				}
			}
			for name := range omittedGradle.names {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(omittedGradle.names, name)
				}
			}
			for name, state := range projectFiles {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					projectBudgets.forPath(name).release(state)
					delete(projectFiles, name)
				}
			}
			for name := range nodePackageLinks {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(nodePackageLinks, name)
				}
			}
			for name := range dpkgLists {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(dpkgLists, name)
				}
			}
			for name := range nodeRuntimeBinaries {
				if removed == "." || removed == name || strings.HasPrefix(name, removed+"/") {
					delete(nodeRuntimeBinaries, name)
				}
			}
			if removed == "." || removed == nodeRuntimeHeaderPath || strings.HasPrefix(nodeRuntimeHeaderPath, removed+"/") {
				nodeRuntimeHeader = nil
			}
			if removed == "." || removed == bunBinaryPath || strings.HasPrefix(bunBinaryPath, removed+"/") {
				bunBinary = nil
			}
			for name := range denoBinaries {
				if ancestorOfTarget(removed, name) {
					delete(denoBinaries, name)
				}
			}
			if removed == "." || removed == httpdBinaryPath || strings.HasPrefix(httpdBinaryPath, removed+"/") {
				httpdBinary = nil
			}
			if removed == "." || removed == haproxyBinaryPath || strings.HasPrefix(haproxyBinaryPath, removed+"/") {
				haproxyBinary = nil
			}
			if removed == "." || removed == memcachedBinaryPath || strings.HasPrefix(memcachedBinaryPath, removed+"/") {
				memcachedBinary = nil
			}
			if removed == "." || removed == micromambaBinaryPath || strings.HasPrefix(micromambaBinaryPath, removed+"/") {
				micromambaBinary = nil
			}
			if removed == "." || removed == phpCLIBinaryPath || strings.HasPrefix(phpCLIBinaryPath, removed+"/") {
				phpCLIBinary = nil
			}
			if removed == "." || removed == phpFPMBinaryPath || strings.HasPrefix(phpFPMBinaryPath, removed+"/") {
				phpFPMBinary = nil
			}
			if removed == "." || removed == postgresBinaryPath || strings.HasPrefix(postgresBinaryPath, removed+"/") {
				postgresBinary = nil
			}
			if removed == "." || removed == redisBinaryPath || strings.HasPrefix(redisBinaryPath, removed+"/") {
				redisBinary = nil
			}
			for _, metadata := range []map[string]databaseState{pythonMetadata, setuptoolsVendor, pythonBundles, pipVendor, nodeMetadata, rubySpecs, rDescriptions, wordpressHeaders} {
				for name := range metadata {
					if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
						delete(metadata, name)
					}
				}
			}
			for name := range rStartupFiles {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(rStartupFiles, name)
				}
			}
			for name := range pythonEggRequirements {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					pythonEggRequirementsBytes -= len(pythonEggRequirements[name].data)
					pythonEggRequirementsLines -= pythonEggRequirements[name].lines
					delete(pythonEggRequirements, name)
				}
			}
			for name := range composerInstalled {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(composerInstalled, name)
				}
			}
			for name := range condaMetadata {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(condaMetadata, name)
				}
			}
			for name := range composerPackageManifests {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(composerPackageManifests, name)
				}
			}
			for name := range dotnetDeps {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(dotnetDeps, name)
				}
			}
			for name := range dotnetAssemblies {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(dotnetAssemblies, name)
				}
			}
			for name := range javaArchives {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(javaArchives, name)
				}
			}
			for name := range elfBinaries {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(elfBinaries, name)
				}
			}
			for name := range rustBinaries {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(rustBinaries, name)
				}
			}
			for name := range pythonRuntimes {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(pythonRuntimes, name)
				}
			}
			for name := range rubyRuntimes {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(rubyRuntimes, name)
				}
			}
			for name := range rubyPlatformConfigs {
				if name == removed || strings.HasPrefix(name, removed+"/") || removed == "." {
					delete(rubyPlatformConfigs, name)
				}
			}
		}
		systemLimited = systemLimited || change.systemLimited
		systemNames := make([]string, 0, len(change.systemFiles))
		for name := range change.systemFiles {
			systemNames = append(systemNames, name)
		}
		sort.Strings(systemNames)
		for _, name := range systemNames {
			state := change.systemFiles[name]
			systemBytes -= len(systemFiles[name].data)
			if _, exists := systemFiles[name]; !exists && len(systemFiles) >= maxImageSystemFiles {
				systemLimited = true
				continue
			}
			if systemBytes+len(state.data) > maxImageSystemTotal {
				state.data, state.status = nil, "limited"
				systemLimited = true
			}
			systemBytes += len(state.data)
			state.layer = layer.Digest
			systemFiles[name] = state
		}
		projectLimited = projectLimited || change.projectLimited
		omittedGradle.overflow = omittedGradle.overflow || change.omittedGradle.overflow
		for name := range change.omittedGradle.names {
			omittedGradle.record(name)
		}
		projectNames := make([]string, 0, len(change.projectFiles))
		for name := range change.projectFiles {
			projectNames = append(projectNames, name)
		}
		sort.Strings(projectNames)
		for _, name := range projectNames {
			state := change.projectFiles[name]
			budget := projectBudgets.forPath(name)
			if old, exists := projectFiles[name]; exists {
				budget.release(old)
			}
			if budget.filesLeft == 0 {
				omittedGradle.record(name)
				projectLimited = true
				continue
			}
			if len(state.data) > budget.bytesLeft {
				projectLimited = true
				state.data, state.status = nil, "limited"
			}
			budget.filesLeft--
			budget.bytesLeft -= len(state.data)
			state.layer = layer.Digest
			projectFiles[name] = state
			delete(omittedGradle.names, name)
		}
		for name, target := range change.nodeLinks {
			if target == "" {
				delete(nodePackageLinks, name)
			} else {
				nodePackageLinks[name] = target
			}
		}
		applyNodePackagePaths(nodePackagePaths, change.nodePackagePaths, change.nodePathRemovals)
		if len(nodePackagePaths) > maxNodePackagePaths {
			return model.Document{}, errors.New("OCI image has too many installed Node package paths")
		}
		for name, data := range change.python {
			pythonMetadata[name] = databaseState{data: data, layer: layer.Digest}
		}
		for name, state := range change.dpkgLists {
			state.layer = layer.Digest
			dpkgLists[name] = state
		}
		dpkgNodeListLimited = dpkgNodeListLimited || change.dpkgNodeListLimited
		dpkgELFLimited = dpkgELFLimited || change.dpkgELFLimited
		if !bundleLimited {
			for name, data := range change.pythonBundles.files {
				pythonBundles[name] = databaseState{data: data, layer: layer.Digest}
			}
			if change.pythonBundles.limited || pythonBundleLimitExceeded(pythonBundles) {
				bundleLimited = true
				clear(pythonBundles)
			}
		}
		for name, data := range change.setuptoolsVendor {
			setuptoolsVendor[name] = databaseState{data: data, layer: layer.Digest}
		}
		eggRequirementNames := make([]string, 0, len(change.pythonEggRequirements))
		for name := range change.pythonEggRequirements {
			eggRequirementNames = append(eggRequirementNames, name)
		}
		sort.Strings(eggRequirementNames)
		for _, name := range eggRequirementNames {
			state := change.pythonEggRequirements[name]
			pythonEggRequirementsBytes -= len(pythonEggRequirements[name].data)
			pythonEggRequirementsLines -= pythonEggRequirements[name].lines
			if pythonEggRequirementsBytes+len(state.data) > maxPythonEggRequirementsTotal || pythonEggRequirementsLines+state.lines > maxPythonEggRequirementsLinesTotal {
				state.data = nil
				state.status = "limited"
				state.lines = 0
			} else {
				pythonEggRequirementsBytes += len(state.data)
				pythonEggRequirementsLines += state.lines
			}
			state.layer = layer.Digest
			pythonEggRequirements[name] = state
		}
		for name, data := range change.pipVendor {
			pipVendor[name] = databaseState{data: data, layer: layer.Digest}
		}
		for name, state := range change.composerInstalled {
			state.layer = layer.Digest
			composerInstalled[name] = state
		}
		for name, state := range change.condaMetadata {
			state.layer = layer.Digest
			condaMetadata[name] = state
		}
		composerPackageNames := make([]string, 0, len(change.composerPackageManifests))
		for name := range change.composerPackageManifests {
			composerPackageNames = append(composerPackageNames, name)
		}
		sort.Strings(composerPackageNames)
		for _, name := range composerPackageNames {
			state := change.composerPackageManifests[name]
			if _, found := composerPackageManifests[name]; !found && len(composerPackageManifests) >= maxComposerPackageFiles {
				composerPackageLimited = true
				continue
			}
			state.layer = layer.Digest
			composerPackageManifests[name] = state
		}
		composerPackageLimited = composerPackageLimited || change.composerPackageLimited
		for name, state := range change.dotnetDeps {
			state.layer = layer.Digest
			dotnetDeps[name] = state
		}
		dotnetAssemblyNames := make([]string, 0, len(change.dotnetAssemblies))
		for name := range change.dotnetAssemblies {
			dotnetAssemblyNames = append(dotnetAssemblyNames, name)
		}
		sort.Strings(dotnetAssemblyNames)
		for _, name := range dotnetAssemblyNames {
			if _, found := dotnetAssemblies[name]; !found && len(dotnetAssemblies) >= maxDotnetAssemblyFiles {
				dotnetAssemblyLimited = true
				continue
			}
			state := change.dotnetAssemblies[name]
			state.layer = layer.Digest
			dotnetAssemblies[name] = state
		}
		dotnetAssemblyLimited = dotnetAssemblyLimited || change.dotnetAssemblyLimited
		for name, data := range change.node {
			nodeMetadata[name] = databaseState{data: data, layer: layer.Digest}
		}
		for name, data := range change.rubySpecs {
			rubySpecs[name] = databaseState{data: data, layer: layer.Digest}
		}
		for name, data := range change.rDescriptions {
			rDescriptions[name] = databaseState{data: data, layer: layer.Digest}
		}
		for name, data := range change.wordpressHeaders {
			wordpressHeaders[name] = databaseState{data: data, layer: layer.Digest}
		}
		if len(wordpressHeaders) > wordpress.MaxFiles {
			return model.Document{}, errors.New("OCI image has too many WordPress plugin headers")
		}
		for name, data := range change.rStartup {
			rStartupFiles[name] = databaseState{data: data, layer: layer.Digest}
		}
		for name, state := range change.java {
			state.layer = layer.Digest
			javaArchives[name] = state
		}
		for name, linked := range change.usrAliases {
			if linked {
				usrAliases[name] = true
			} else {
				delete(usrAliases, name)
			}
		}
		for name, state := range change.elfBinaries {
			elfBinaries[name] = state
		}
		goScanLimited = goScanLimited || change.goLimited
		for name, state := range change.rustBinaries {
			rustBinaries[name] = state
		}
		rustScanLimited = rustScanLimited || change.rustLimited
		for name, state := range change.pythonRuntimes {
			pythonRuntimes[name] = state
		}
		pythonRuntimeLimited = pythonRuntimeLimited || change.pythonRuntimeLimited
		for name, state := range change.rubyRuntimes {
			rubyRuntimes[name] = state
		}
		rubyRuntimeLimited = rubyRuntimeLimited || change.rubyRuntimeLimited
		for name, state := range change.rubyPlatformConfigs {
			rubyPlatformConfigs[name] = state
		}
		maps.Copy(nodeRuntimeBinaries, change.nodeRuntimeBinaries)
		if change.nodeRuntimeHeader != nil {
			nodeRuntimeHeader = change.nodeRuntimeHeader
		}
		if change.bunBinary != nil {
			bunBinary = change.bunBinary
		}
		maps.Copy(denoBinaries, change.denoBinaries)
		if len(denoBinaries) > maxGoBinaryImageFiles {
			return model.Document{}, errors.New("OCI image has too many Deno executable candidates")
		}
		if change.httpdBinary != nil {
			httpdBinary = change.httpdBinary
		}
		if change.haproxyBinary != nil {
			haproxyBinary = change.haproxyBinary
		}
		if change.memcachedBinary != nil {
			memcachedBinary = change.memcachedBinary
		}
		if change.micromambaBinary != nil {
			micromambaBinary = change.micromambaBinary
		}
		if change.phpCLIBinary != nil {
			phpCLIBinary = change.phpCLIBinary
		}
		if change.phpFPMBinary != nil {
			phpFPMBinary = change.phpFPMBinary
		}
		if change.postgresBinary != nil {
			postgresBinary = change.postgresBinary
		}
		if change.redisBinary != nil {
			redisBinary = change.redisBinary
		}
		if len(pythonMetadata)+len(setuptoolsVendor) > maxPythonMetadataFiles {
			return model.Document{}, errors.New("OCI image has too many Python metadata files")
		}
		if len(pythonEggRequirements) > maxPythonMetadataFiles {
			return model.Document{}, errors.New("OCI image has too many installed Python egg-info requirements files")
		}
		metadataBytes := 0
		for _, state := range pythonMetadata {
			metadataBytes += len(state.data)
		}
		for _, state := range setuptoolsVendor {
			metadataBytes += len(state.data)
		}
		if metadataBytes > maxPythonMetadataTotal {
			return model.Document{}, errors.New("OCI image installed Python metadata exceeded size limit")
		}
		if len(pipVendor) > maxPipVendorFiles {
			return model.Document{}, errors.New("OCI image has too many pip vendor manifests")
		}
		if len(composerInstalled) > maxComposerInstalledFiles {
			return model.Document{}, errors.New("OCI image has too many Composer installed manifests")
		}
		if len(condaMetadata) > maxCondaMetadataFiles {
			return model.Document{}, errors.New("OCI image has too many Conda package records")
		}
		condaBytes := 0
		for _, state := range condaMetadata {
			condaBytes += len(state.data)
		}
		if condaBytes > maxCondaMetadataTotal {
			return model.Document{}, errors.New("OCI image Conda package records exceeded size limit")
		}
		if len(dotnetDeps) > maxDotnetDepsFiles {
			return model.Document{}, errors.New("OCI image has too many .NET deps manifests")
		}
		dotnetBytes := 0
		for _, state := range dotnetDeps {
			dotnetBytes += len(state.data)
		}
		if dotnetBytes > maxDotnetDepsTotal {
			return model.Document{}, errors.New("OCI image .NET deps manifests exceeded size limit")
		}
		composerBytes := 0
		for _, state := range composerInstalled {
			composerBytes += len(state.data)
		}
		if composerBytes > maxComposerInstalledTotal {
			return model.Document{}, errors.New("OCI image Composer installed manifests exceeded size limit")
		}
		if len(nodeMetadata) > maxNodeMetadataFiles {
			return model.Document{}, errors.New("OCI image has too many installed Node package manifests")
		}
		dpkgNodePaths, dpkgNodeFiles, dpkgBytes := 0, 0, 0
		for _, state := range dpkgLists {
			if len(state.paths) > 0 {
				dpkgNodeFiles++
			}
			dpkgNodePaths += len(state.paths)
			dpkgBytes += len(state.data)
		}
		if dpkgELFLimited || dpkgBytes > maxDPKGInfoListLayerBytes || len(dpkgLists) > 2*maxDPKGInfoListFiles {
			dpkgELFLimited = true
			for name, state := range dpkgLists {
				if len(state.paths) == 0 {
					delete(dpkgLists, name)
					continue
				}
				state.data = nil
				dpkgLists[name] = state
			}
		}
		if dpkgNodeFiles > maxDPKGInfoListFiles {
			return model.Document{}, errors.New("OCI image has too many dpkg Node ownership lists")
		}
		if dpkgNodePaths > maxDPKGNodeOwnedPaths {
			return model.Document{}, errors.New("OCI image has too many dpkg-owned Node manifests")
		}
		if len(nodePackageLinks) > maxNodePackageLinks {
			return model.Document{}, errors.New("OCI image has too many Node package links")
		}
		nodeBytes := 0
		for _, state := range nodeMetadata {
			nodeBytes += len(state.data)
		}
		if nodeBytes > maxNodeMetadataTotal {
			return model.Document{}, errors.New("OCI image installed Node package metadata exceeded size limit")
		}
		if len(rubySpecs) > maxRubySpecFiles {
			return model.Document{}, errors.New("OCI image has too many installed Ruby gemspecs")
		}
		rubyBytes := 0
		for _, state := range rubySpecs {
			rubyBytes += len(state.data)
		}
		if rubyBytes > maxRubySpecTotal {
			return model.Document{}, errors.New("OCI image installed Ruby gemspecs exceeded size limit")
		}
		if len(rDescriptions) > maxRDescriptionFiles {
			return model.Document{}, errors.New("OCI image has too many installed R DESCRIPTION files")
		}
		rBytes := 0
		for _, state := range rDescriptions {
			rBytes += len(state.data)
		}
		if rBytes > maxRDescriptionTotal {
			return model.Document{}, errors.New("OCI image installed R DESCRIPTION files exceeded size limit")
		}
		if len(javaArchives) > maxJavaArchiveFiles {
			return model.Document{}, errors.New("OCI image has too many Java archives")
		}
		javaBytes := 0
		for _, state := range javaArchives {
			javaBytes += len(state.data)
		}
		if javaBytes > maxJavaArchiveTotal {
			return model.Document{}, errors.New("OCI image Java archives exceeded size limit")
		}
		if len(elfBinaries) > maxGoBinaryImageFiles {
			return model.Document{}, errors.New("OCI image has too many ELF binary records")
		}
		if len(rustBinaries) > maxGoBinaryImageFiles {
			return model.Document{}, errors.New("OCI image has too many Rust audit binary records")
		}
		if len(pythonRuntimes) > maxPythonRuntimeFiles {
			return model.Document{}, errors.New("OCI image has too many Python runtime library records")
		}
		if len(rubyRuntimes) > maxRubyRuntimeFiles {
			return model.Document{}, errors.New("OCI image has too many Ruby runtime library records")
		}
		if len(rubyPlatformConfigs) > maxRubyPlatformConfigs {
			return model.Document{}, errors.New("OCI image has too many Ruby platform config records")
		}
		elfComponents := 0
		for _, state := range elfBinaries {
			elfComponents += len(state.document.Components) + len(state.notes)
		}
		if elfComponents > 50000 {
			return model.Document{}, errors.New("OCI image has too many ELF component records")
		}
		rustPackages := 0
		for _, state := range rustBinaries {
			rustPackages += len(state.document.Components)
		}
		if rustPackages > 50000 {
			return model.Document{}, errors.New("OCI image has too many Rust audit package records")
		}
	}
	if len(startupPaths) > 0 {
		files := map[string][]byte{}
		for key, name := range startupPaths {
			if state, found := rStartupFiles[name]; found {
				files[key] = state.data
			}
		}
		var startupIssues []model.Issue
		rLibraryRoots, startupIssues = applyRStartupRoots(choice.config.Config.Env, files)
		_, pathIssues := rStartupPaths(choice.config.Config.Env)
		rLibraryIssues = append(pathIssues, startupIssues...)
	}
	platform := choice.config.OS + "/" + choice.config.Architecture
	if choice.config.Variant != "" {
		platform += "/" + choice.config.Variant
	}
	for _, name := range rpmWALPaths {
		if state, found := databases[name]; found && len(state.data) != 0 {
			return model.Document{}, fmt.Errorf("RPM SQLite database has an uncheckpointed WAL: %s", name)
		}
	}
	installedDatabases := 0
	for _, name := range databasePaths {
		if _, found := databases[name]; found {
			installedDatabases++
		}
	}
	if _, hasStatus := databases[statusPath]; !hasStatus {
		for name := range systemFiles {
			if isDPKGStatusFragment(name) {
				installedDatabases++
				break
			}
		}
	}
	nodeMetadataPaths := map[string]bool{}
	for name := range nodeMetadata {
		nodeMetadataPaths[name] = true
	}
	nodeAliases, nodeLinkIssues := resolveNodePackageLinks(nodePackageLinks, nodeMetadataPaths)
	doc := common.NewDocument(layout, project, "oci", nil)
	doc.Sources = sources
	doc.Coverage.Platforms = []string{platform}
	if systemLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "image_system_metadata_scan_limited"})
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues, nodeLinkIssues...)
	doc.Coverage.Issues = append(doc.Coverage.Issues, rLibraryIssues...)
	if goScanLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_scan_limited"})
	}
	if rustScanLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "rust_auditable_scan_limited"})
	}
	if pythonRuntimeLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_runtime_scan_limited"})
	}
	if rubyRuntimeLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_runtime_scan_limited"})
	}
	if composerPackageLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "composer_package_manifest_scan_limited"})
	}
	if projectLimited {
		omittedGradle.suppressUncertainFallbacks(projectFiles)
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "image_lockfile_scan_limited"})
	}
	resolveSharedObjects(elfBinaries, systemFiles, project)
	if installedDatabases == 0 && len(systemFiles) == 0 && len(pythonMetadata) == 0 && len(setuptoolsVendor) == 0 && len(pipVendor) == 0 && len(composerInstalled) == 0 && len(condaMetadata) == 0 && len(dotnetDeps) == 0 && len(dotnetAssemblies) == 0 && len(nodeMetadata) == 0 && len(rubySpecs) == 0 && len(rDescriptions) == 0 && len(wordpressHeaders) == 0 && len(javaArchives) == 0 && len(elfBinaries) == 0 && len(rustBinaries) == 0 && len(pythonRuntimes) == 0 && len(rubyRuntimes) == 0 && len(nodeRuntimeBinaries) == 0 && nodeRuntimeHeader == nil && bunBinary == nil && len(denoBinaries) == 0 && httpdBinary == nil && haproxyBinary == nil && memcachedBinary == nil && micromambaBinary == nil && phpCLIBinary == nil && phpFPMBinary == nil && postgresBinary == nil && redisBinary == nil {
		doc.Coverage.GraphState = "unknown"
		doc.Coverage.OriginState = "unknown"
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "os_package_database_not_found", Name: "dpkg,apk,rpm"}, model.Issue{Code: "image_package_metadata_not_found"})
		if err := correlateImageLocks(&doc, projectFiles); err != nil {
			return model.Document{}, err
		}
		common.Finalize(&doc)
		doc.Coverage.GraphState = "unknown"
		return doc, nil
	}
	_, hasMainStatus := databases[statusPath]
	if err := collectImageSystemMetadata(&doc, systemFiles, hasMainStatus, osReleases, choice.config.Architecture); err != nil {
		return model.Document{}, err
	}
	if installedDatabases == 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "os_package_database_not_found", Name: "dpkg,apk,rpm"})
	}
	apkDatabases := 0
	for _, name := range apk.DatabasePaths {
		if _, found := databases[name]; found {
			apkDatabases++
		}
	}
	if apkDatabases > 1 {
		return model.Document{}, errors.New("OCI image has multiple APK databases; active database is ambiguous")
	}

	owners := elfOwnerRequests(elfBinaries, usrAliases)
	var rpmDatabases []string
	for _, name := range rpm.DatabasePaths {
		if _, found := databases[name]; found {
			rpmDatabases = append(rpmDatabases, name)
		}
	}
	if len(rpmDatabases) > 1 {
		selected, ok := rpm.SelectDatabase(rpmDatabases, func(name string) bool { return rpm.EmptySQLite(databases[name].data) })
		if !ok {
			return model.Document{}, errors.New("OCI image has multiple RPM databases; active database is ambiguous")
		}
		for _, name := range rpmDatabases {
			if name != selected {
				delete(databases, name)
			}
		}
	}
	for _, name := range databasePaths {
		state, found := databases[name]
		if !found {
			continue
		}
		evidencePath := "oci:" + state.layer + "!/" + name
		var database model.Document
		if name == statusPath {
			database, err = dpkg.CollectImageStatus(state.data, evidencePath, project)
		} else if slices.Contains(apk.DatabasePaths, name) {
			database, err = apk.CollectBytesWithOwners(state.data, evidencePath, project, owners)
		} else {
			database, err = rpm.CollectBytesWithOwners(state.data, evidencePath, project, owners)
		}
		if err != nil {
			return model.Document{}, fmt.Errorf("invalid %s database in OCI image: %w", name, err)
		}
		if len(database.Components) > 0 {
			release, ok := finalOSRelease(osReleases)
			if ok {
				for i := range database.Components {
					setOSPackagePURL(&database.Components[i], name, release)
				}
			}
		}
		doc.Components = append(doc.Components, database.Components...)
		doc.Edges = append(doc.Edges, database.Edges...)
		doc.Origins = append(doc.Origins, database.Origins...)
		doc.Development = append(doc.Development, database.Development...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, database.Coverage.Issues...)
	}
	recordDPKGOwners(&doc, owners, dpkgLists, dpkgELFLimited, hasMainStatus)
	resolveELFOwners(&doc, elfBinaries, owners)
	condaNames := make([]string, 0, len(condaMetadata))
	for name := range condaMetadata {
		condaNames = append(condaNames, name)
	}
	sort.Strings(condaNames)
	var condaRecords []conda.InstalledRecord
	for _, name := range condaNames {
		state := condaMetadata[name]
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conda_installed_metadata_" + state.status, Name: name})
			continue
		}
		installed, record, err := conda.CollectInstalledRecord(state.data, "oci:"+state.layer+"!/"+name, project, name)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conda_installed_metadata_invalid", Name: name})
			continue
		}
		condaRecords = append(condaRecords, record)
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Origins = append(doc.Origins, installed.Origins...)
	}
	if len(condaRecords) > 0 {
		conda.LinkInstalledDependencies(&doc, condaRecords)
		doc.Coverage.Issues = append(doc.Coverage.Issues,
			model.Issue{Code: "conda_installed_dependency_constraints_unverified"},
			model.Issue{Code: "conda_distribution_origin_unverified"})
	}
	pythonNames := make([]string, 0, len(pythonMetadata))
	for name := range pythonMetadata {
		pythonNames = append(pythonNames, name)
	}
	sort.Strings(pythonNames)
	var installedRecords []python.InstalledRecord
	for _, name := range pythonNames {
		state := pythonMetadata[name]
		evidencePath := "oci:" + state.layer + "!/" + name
		installed, err := python.CollectInstalledMetadata(state.data, evidencePath, project, name)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_installed_metadata_invalid", Name: name})
			continue
		}
		record := python.InstalledRecord{Component: installed.Components[0], Metadata: state.data, MetadataPath: name}
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Origins = append(doc.Origins, installed.Origins...)
		doc.Development = append(doc.Development, installed.Development...)
		for _, issue := range installed.Coverage.Issues {
			if issue.Code != "declared_dependencies_unresolved" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
			}
		}
		if strings.HasSuffix(name, ".egg-info/PKG-INFO") {
			requirementsPath := path.Join(path.Dir(name), "requires.txt")
			if requirements, found := pythonEggRequirements[requirementsPath]; found {
				if requirements.status != "" {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_egg_requirements_unscanned", Name: installed.Components[0].Name})
				} else {
					hash := sha256.Sum256(requirements.data)
					record.EggRequirements = requirements.data
					record.EggRequirementsEvidence = model.Evidence{Collector: "python-egg-info", InputPath: "oci:" + requirements.layer + "!/" + requirementsPath, InputDigest: "sha256:" + hex.EncodeToString(hash[:]), Method: "installed-requirements"}
				}
			}
		}
		installedRecords = append(installedRecords, record)
	}
	python.LinkInstalledRequirements(&doc, installedRecords)
	if bundleLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_vendor_scan_limited"})
	} else {
		linkPythonBundles(&doc, project, installedRecords, pythonBundles)
	}
	setuptoolsVendorNames := make([]string, 0, len(setuptoolsVendor))
	for name := range setuptoolsVendor {
		setuptoolsVendorNames = append(setuptoolsVendorNames, name)
	}
	sort.Strings(setuptoolsVendorNames)
	for _, name := range setuptoolsVendorNames {
		state := setuptoolsVendor[name]
		siteDir := path.Dir(path.Dir(path.Dir(path.Dir(name))))
		setuptoolsID := ""
		matches := 0
		for _, record := range installedRecords {
			if strings.EqualFold(record.Component.Name, "setuptools") && record.Component.Context == "location="+siteDir {
				setuptoolsID = record.Component.ID
				matches++
			}
		}
		if matches != 1 {
			setuptoolsID = ""
		}
		evidencePath := "oci:" + state.layer + "!/" + name
		vendorDoc, err := collectSetuptoolsVendor(state.data, evidencePath, project, name, setuptoolsID)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "setuptools_vendor_metadata_invalid", Name: name})
			continue
		}
		doc.Components = append(doc.Components, vendorDoc.Components...)
		doc.Development = append(doc.Development, vendorDoc.Development...)
		doc.Edges = append(doc.Edges, vendorDoc.Edges...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, vendorDoc.Coverage.Issues...)
	}
	vendorNames := make([]string, 0, len(pipVendor))
	for name := range pipVendor {
		vendorNames = append(vendorNames, name)
	}
	sort.Strings(vendorNames)
	for _, name := range vendorNames {
		state := pipVendor[name]
		pipID := ""
		matches := 0
		sitePackages := path.Dir(path.Dir(path.Dir(name)))
		for _, record := range installedRecords {
			if strings.EqualFold(record.Component.Name, "pip") && record.Component.Context == "location="+sitePackages {
				pipID = record.Component.ID
				matches++
			}
		}
		if matches != 1 {
			pipID = ""
		}
		evidencePath := "oci:" + state.layer + "!/" + name
		vendorDoc, err := collectPipVendor(state.data, evidencePath, project, name, pipID)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "pip_vendor_manifest_invalid", Name: name})
			continue
		}
		doc.Components = append(doc.Components, vendorDoc.Components...)
		doc.Edges = append(doc.Edges, vendorDoc.Edges...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, vendorDoc.Coverage.Issues...)
	}
	composerNames := make([]string, 0, len(composerInstalled))
	for name := range composerInstalled {
		composerNames = append(composerNames, name)
	}
	sort.Strings(composerNames)
	for _, name := range composerNames {
		state := composerInstalled[name]
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "composer_installed_metadata_" + state.status, Name: name})
			continue
		}
		evidencePath := "oci:" + state.layer + "!/" + name
		installed, err := composer.CollectInstalled(state.data, evidencePath, project, name)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "composer_installed_metadata_invalid", Name: name})
			continue
		}
		verifyComposerPackageManifests(&installed, name, state.data, composerPackageManifests)
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Origins = append(doc.Origins, installed.Origins...)
		doc.Development = append(doc.Development, installed.Development...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
	}
	dotnetNames := make([]string, 0, len(dotnetDeps))
	for name := range dotnetDeps {
		dotnetNames = append(dotnetNames, name)
	}
	sort.Strings(dotnetNames)
	assemblyUsers := map[string]map[string]bool{}
	installedDotnet := map[string]model.Document{}
	for _, manifestPath := range dotnetNames {
		state := dotnetDeps[manifestPath]
		if state.status != "" {
			continue
		}
		installed, err := nuget.CollectInstalledDeps(state.data, "oci:"+state.layer+"!/"+manifestPath, project, manifestPath)
		if err != nil {
			continue
		}
		installedDotnet[manifestPath] = installed
		candidatesByIdentity := nuget.RuntimeAssemblyCandidates(state.data, manifestPath)
		for _, component := range installed.Components {
			identity := strings.ToLower(component.Name + "/" + component.Version)
			candidates := candidatesByIdentity[identity]
			for _, candidate := range candidates {
				if assemblyUsers[candidate.Path] == nil {
					assemblyUsers[candidate.Path] = map[string]bool{}
				}
				assemblyUsers[candidate.Path][manifestPath+"\x00"+identity] = true
			}
		}
	}
	for _, name := range dotnetNames {
		state := dotnetDeps[name]
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "dotnet_deps_metadata_" + state.status, Name: name})
			continue
		}
		installed, found := installedDotnet[name]
		if !found {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "dotnet_deps_metadata_invalid", Name: name})
			continue
		}
		verifyDotnetRuntimeAssemblies(&installed, state.data, name, dotnetAssemblies, assemblyUsers)
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
	}
	collectDotnetSDKs(&doc, systemFiles, dotnetAssemblies)
	collectStandaloneDotnetAssemblies(&doc, dotnetAssemblies, assemblyUsers)
	if dotnetAssemblyLimited {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "dotnet_runtime_assembly_scan_limited"})
	}
	nodeNames := make([]string, 0, len(nodeMetadata))
	for name := range nodeMetadata {
		nodeNames = append(nodeNames, name)
	}
	sort.Strings(nodeNames)
	var installedNodeRecords []npm.InstalledRecord
	var blockedNodePaths []string
	for name := range nodePackagePaths {
		manifest := name + "/package.json"
		if _, present := nodeMetadata[manifest]; !present {
			blockedNodePaths = append(blockedNodePaths, manifest)
		}
	}
	reachableStore := map[string]bool{}
	for _, physical := range nodeAliases {
		reachableStore[physical] = true
	}
	for _, name := range nodeNames {
		if npm.IsPnpmStorePackagePath(name) && !reachableStore[name] {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_pnpm_store_unlinked", Name: name})
			continue
		}
		state := nodeMetadata[name]
		evidencePath := "oci:" + state.layer + "!/" + name
		installed, err := npm.CollectInstalledPackage(state.data, evidencePath, project, name)
		if err != nil {
			blockedNodePaths = append(blockedNodePaths, name)
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_installed_metadata_invalid", Name: name})
			continue
		}
		installedNodeRecords = append(installedNodeRecords, npm.InstalledRecord{Component: installed.Components[0], Metadata: state.data, MetadataPath: name})
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Origins = append(doc.Origins, installed.Origins...)
		doc.Development = append(doc.Development, installed.Development...)
		for _, issue := range installed.Coverage.Issues {
			if issue.Code != "declared_dependencies_unresolved" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, issue)
			}
		}
	}
	npm.LinkInstalledDependencies(&doc, installedNodeRecords, nodeAliases, blockedNodePaths)
	linkSystemNodeOwners(&doc, installedNodeRecords, dpkgLists, dpkgNodeListLimited)
	rubyNames := make([]string, 0, len(rubySpecs))
	for name := range rubySpecs {
		rubyNames = append(rubyNames, name)
	}
	sort.Strings(rubyNames)
	rubyInstalled := false
	rubyRecords := make([]rubyInstalledRecord, 0, len(rubyNames))
	for _, name := range rubyNames {
		state := rubySpecs[name]
		evidencePath := "oci:" + state.layer + "!/" + name
		installed, err := inspectInstalledRubySpec(state.data, evidencePath, project, name)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_spec_invalid", Name: name})
			continue
		}
		rubyInstalled = true
		rubyRecords = append(rubyRecords, rubyInstalledRecord{component: installed.Components[0], metadata: state.data, metadataPath: name})
		doc.Development = append(doc.Development, installed.Development...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
	}
	if rubyInstalled {
		configNames := make([]string, 0, len(rubyPlatformConfigs))
		for name := range rubyPlatformConfigs {
			configNames = append(configNames, name)
		}
		sort.Strings(configNames)
		for _, name := range configNames {
			if status := rubyPlatformConfigs[name].status; status != "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_platform_config_" + status, Name: name})
			}
		}
		linkInstalledRubyDependencies(&doc, rubyRecords, rubyRuntimes, rubyLocalPlatform(rubyRuntimes, rubyPlatformConfigs))
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_installed_activation_unresolved"}, model.Issue{Code: "ruby_installed_origin_unavailable"})
	}
	rNames := make([]string, 0, len(rDescriptions))
	wordpressNames := make([]string, 0, len(wordpressHeaders))
	for name := range wordpressHeaders {
		wordpressNames = append(wordpressNames, name)
	}
	sort.Strings(wordpressNames)
	var wordpressRecords []wordpress.Record
	for _, name := range wordpressNames {
		state := wordpressHeaders[name]
		if state.data == nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "wordpress_plugin_header_unavailable", Scope: name})
			continue
		}
		record, found, err := wordpress.Parse(state.data, "oci:"+state.layer+"!/"+name, name)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "wordpress_plugin_header_invalid", Scope: name})
			continue
		}
		if found {
			wordpressRecords = append(wordpressRecords, record)
		}
	}
	wordpress.Append(&doc, wordpressRecords)
	for name := range rDescriptions {
		rNames = append(rNames, name)
	}
	sort.Strings(rNames)
	rRecords := make([]rInstalledRecord, 0, len(rNames))
	for _, name := range rNames {
		if !isInstalledRDescriptionPath(name, rLibraryRoots) {
			continue
		}
		state := rDescriptions[name]
		record, installed, err := inspectInstalledRDescription(state.data, "oci:"+state.layer+"!/"+name, name, rLibraryRoots)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "r_installed_description_invalid", Name: name})
			continue
		}
		if !installed {
			continue
		}
		if variable, matched := rDescriptionLibrarySource(name, rLibraryRoots); matched && variable != "" {
			record.component.Evidence = append(record.component.Evidence, model.Evidence{Collector: "r-library-config", InputPath: "oci:" + choice.configDigest, InputDigest: choice.configDigest, Pointer: "config.Env/" + variable, Method: "configured-library-path"})
			if startupPath, selected := startupPaths[variable]; selected {
				if startup, found := rStartupFiles[startupPath]; found {
					hash := sha256.Sum256(startup.data)
					pointer := ".libPaths"
					if variable == "R_ENVIRON" {
						pointer = "R_LIBS*"
					}
					record.component.Evidence = append(record.component.Evidence, model.Evidence{Collector: "r-library-startup", InputPath: "oci:" + startup.layer + "!/" + startupPath, InputDigest: "sha256:" + hex.EncodeToString(hash[:]), Pointer: pointer, Method: "startup-library-path"})
				}
			}
		}
		recordRDevelopment(&doc, record)
		rRecords = append(rRecords, record)
		doc.Components = append(doc.Components, record.component)
		doc.Edges = append(doc.Edges, model.Edge{From: "root", To: record.component.ID, Kind: "installed", Evidence: record.component.Evidence[0]})
	}
	if len(rRecords) > 0 {
		linkInstalledRDependencies(&doc, rRecords)
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "r_installed_origin_unavailable"})
	}
	javaNames := make([]string, 0, len(javaArchives))
	for name := range javaArchives {
		javaNames = append(javaNames, name)
	}
	sort.Strings(javaNames)
	for _, name := range javaNames {
		state := javaArchives[name]
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "java_installed_archive_" + state.status, Name: name})
			continue
		}
		evidencePath := "oci:" + state.layer + "!/" + name
		installed, err := javaarchive.CollectBytes(state.data, evidencePath, project)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "java_installed_archive_invalid", Name: name})
			continue
		}
		for i := range installed.Components {
			installed.Components[i].Context = "location=/" + name
		}
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Origins = append(doc.Origins, installed.Origins...)
		doc.Development = append(doc.Development, installed.Development...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
	}
	elfNames := make([]string, 0, len(elfBinaries))
	for name := range elfBinaries {
		elfNames = append(elfNames, name)
	}
	sort.Strings(elfNames)
	notes := noteIndex{}
	for _, name := range elfNames {
		state := elfBinaries[name]
		for _, note := range state.notes {
			notes.append(&doc, note)
		}
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_" + state.status, Name: name})
			continue
		}
		installed := state.document
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Origins = append(doc.Origins, installed.Origins...)
		doc.Development = append(doc.Development, installed.Development...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
	}
	rustNames := make([]string, 0, len(rustBinaries))
	for name := range rustBinaries {
		rustNames = append(rustNames, name)
	}
	sort.Strings(rustNames)
	for _, name := range rustNames {
		state := rustBinaries[name]
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "rust_auditable_" + state.status, Name: name})
			continue
		}
		installed := state.document
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
	}
	pythonRuntimeNames := make([]string, 0, len(pythonRuntimes))
	for name := range pythonRuntimes {
		pythonRuntimeNames = append(pythonRuntimeNames, name)
	}
	sort.Strings(pythonRuntimeNames)
	for _, name := range pythonRuntimeNames {
		state := pythonRuntimes[name]
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_runtime_" + state.status, Name: name})
			continue
		}
		installed := state.document
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
	}
	rubyRuntimeNames := make([]string, 0, len(rubyRuntimes))
	for name := range rubyRuntimes {
		rubyRuntimeNames = append(rubyRuntimeNames, name)
	}
	sort.Strings(rubyRuntimeNames)
	for _, name := range rubyRuntimeNames {
		state := rubyRuntimes[name]
		if state.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "ruby_runtime_" + state.status, Name: name})
			continue
		}
		installed := state.document
		doc.Components = append(doc.Components, installed.Components...)
		doc.Edges = append(doc.Edges, installed.Edges...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
	}
	if postgresBinary != nil {
		if postgresBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "postgres_runtime_" + postgresBinary.status, Name: postgresBinaryPath})
		} else {
			installed := postgresBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if redisBinary != nil {
		if redisBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "redis_runtime_" + redisBinary.status, Name: redisBinaryPath})
		} else {
			installed := redisBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if bunBinary != nil {
		if bunBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "bun_runtime_" + bunBinary.status, Name: bunBinaryPath})
		} else {
			installed := bunBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	for _, denoBinaryPath := range slices.Sorted(maps.Keys(denoBinaries)) {
		denoBinary := denoBinaries[denoBinaryPath]
		if denoBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "deno_runtime_" + denoBinary.status, Name: denoBinaryPath})
		} else {
			installed := denoBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if httpdBinary != nil {
		if httpdBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "httpd_server_" + httpdBinary.status, Name: httpdBinaryPath})
		} else {
			installed := httpdBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if haproxyBinary != nil {
		if haproxyBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "haproxy_server_" + haproxyBinary.status, Name: haproxyBinaryPath})
		} else {
			installed := haproxyBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if memcachedBinary != nil {
		if memcachedBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "memcached_server_" + memcachedBinary.status, Name: memcachedBinaryPath})
		} else {
			installed := memcachedBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if micromambaBinary != nil {
		if micromambaBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "micromamba_runtime_" + micromambaBinary.status, Name: micromambaBinaryPath})
		} else {
			installed := micromambaBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if phpCLIBinary != nil {
		if phpCLIBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "php_cli_" + phpCLIBinary.status, Name: phpCLIBinaryPath})
		} else {
			installed := phpCLIBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	if phpFPMBinary != nil {
		if phpFPMBinary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "php_fpm_" + phpFPMBinary.status, Name: phpFPMBinaryPath})
		} else {
			installed := phpFPMBinary.document
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
		}
	}
	for name, binary := range nodeRuntimeBinaries {
		header := nodeRuntimeHeader
		if name != nodeRuntimeBinaryPath {
			header = nil // The /usr/local header only describes that installation.
		}
		if binary.status != "" {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_runtime_" + binary.status, Name: name})
		} else {
			installed, err := nodeRuntimeDocument(name, binary, header, project)
			if err != nil {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_runtime_version_mismatch", Name: name})
			} else {
				doc.Components = append(doc.Components, installed.Components...)
				doc.Edges = append(doc.Edges, installed.Edges...)
				doc.Coverage.Issues = append(doc.Coverage.Issues, installed.Coverage.Issues...)
			}
		}
	}
	if nodeRuntimeHeader != nil && nodeRuntimeHeader.status != "" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_runtime_" + nodeRuntimeHeader.status, Name: nodeRuntimeHeaderPath})
	}
	for i := range doc.Components {
		setImageProductPURL(&doc.Components[i])
	}
	collectImagePythonDirectURLs(&doc, projectFiles)
	if err := correlateImageLocks(&doc, projectFiles); err != nil {
		return model.Document{}, err
	}
	for i := range doc.Components {
		doc.Components[i].Context += ";image=" + platform
	}
	common.Finalize(&doc)
	return doc, nil
}

func readLocalMetadata(file string) ([]byte, error) {
	info, err := os.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxMetadataBytes {
		return nil, fmt.Errorf("invalid OCI metadata file: %s", file)
	}
	return os.ReadFile(file)
}

func collectManifests(layout string, item descriptor, requestedPlatform string, depth int, seen map[string]bool, out *[]descriptor, sources *[]string) error {
	if depth > 8 || len(*out) > 128 {
		return errors.New("OCI image index exceeds traversal limit")
	}
	if item.Annotations["vnd.docker.reference.type"] == "attestation-manifest" && item.Platform != nil && item.Platform.OS == "unknown" && item.Platform.Architecture == "unknown" {
		return nil // Docker attaches attestations as non-runnable manifests.
	}
	if requestedPlatform != "" && item.Platform != nil && !descriptorMatchesPlatform(item, requestedPlatform) {
		return nil // Unselected platform blobs may be absent from sparse archives.
	}
	if item.MediaType != manifestMediaType && item.MediaType != dockerManifestType && item.MediaType != indexMediaType && item.MediaType != dockerIndexType {
		return nil // indexes may contain artifact descriptors
	}
	if seen[item.Digest] {
		return nil
	}
	seen[item.Digest] = true
	if item.MediaType == manifestMediaType || item.MediaType == dockerManifestType {
		*out = append(*out, item)
		return nil
	}
	data, source, err := readBlob(layout, item, maxMetadataBytes)
	if err != nil {
		return err
	}
	*sources = append(*sources, source)
	var nested imageIndex
	if err := json.Unmarshal(data, &nested); err != nil || nested.SchemaVersion != 2 {
		return errors.New("invalid nested OCI image index")
	}
	for _, child := range nested.Manifests {
		if err := collectManifests(layout, child, requestedPlatform, depth+1, seen, out, sources); err != nil {
			return err
		}
	}
	return nil
}

func descriptorMatchesPlatform(item descriptor, requested string) bool {
	parts := strings.Split(requested, "/")
	if item.Platform.OS != parts[0] || item.Platform.Architecture != parts[1] {
		return false
	}
	return len(parts) == 2 || item.Platform.Variant == "" || item.Platform.Variant == parts[2]
}

func matchesPlatform(requested, actual string) bool {
	return requested == actual || strings.Count(requested, "/") == 1 && strings.HasPrefix(actual, requested+"/")
}

func blobPath(layout string, item descriptor) (string, error) {
	if !sha256Digest.MatchString(item.Digest) || item.Size < 0 {
		return "", errors.New("unsupported or invalid OCI blob descriptor")
	}
	file := filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(item.Digest, "sha256:"))
	for _, part := range []string{filepath.Join(layout, "blobs"), filepath.Join(layout, "blobs", "sha256"), file} {
		info, err := os.Lstat(part)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("OCI blob path contains a symlink")
		}
	}
	info, err := os.Stat(file)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() != item.Size {
		return "", errors.New("OCI blob size does not match descriptor")
	}
	return file, nil
}

func readBlob(layout string, item descriptor, limit int64) ([]byte, string, error) {
	file, err := blobPath(layout, item)
	if err != nil {
		return nil, "", err
	}
	if item.Size > limit {
		return nil, "", errors.New("OCI metadata blob exceeded size limit")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, "", err
	}
	hash := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(hash[:]) != item.Digest {
		return nil, "", errors.New("OCI blob digest mismatch")
	}
	return data, file, nil
}

type databaseChange struct {
	deleted bool
	present bool
	data    []byte
}

type osReleaseChange struct {
	deleted, present bool
	data             []byte
	link             string
}

type osReleaseState struct {
	data  []byte
	link  string
	layer string
}

type osReleaseIdentity struct {
	id, version string
	evidence    model.Evidence
}

// finalOSRelease uses /etc/os-release in preference to /usr/lib/os-release.
// A symlink is followed only when its target is the tracked /usr/lib file.
func finalOSRelease(files map[string]osReleaseState) (osReleaseIdentity, bool) {
	name := etcOSReleasePath
	state, found := files[name]
	if found && state.link != "" {
		target := state.link
		if strings.HasPrefix(target, "/") {
			target = strings.TrimPrefix(target, "/")
		} else {
			target = path.Clean(path.Join(path.Dir(name), target))
		}
		if target != usrOSReleasePath {
			return osReleaseIdentity{}, false
		}
		name = usrOSReleasePath
		state, found = files[name]
	} else if !found {
		name = usrOSReleasePath
		state, found = files[name]
	}
	if !found || len(state.data) == 0 || len(state.data) > maxOSReleaseBytes {
		return osReleaseIdentity{}, false
	}
	id, version, ok := parseOSRelease(state.data)
	if !ok {
		return osReleaseIdentity{}, false
	}
	hash := sha256.Sum256(state.data)
	return osReleaseIdentity{id: id, version: version, evidence: model.Evidence{
		Collector: "oci-os-release", InputPath: "oci:" + state.layer + "!/" + name,
		InputDigest: "sha256:" + hex.EncodeToString(hash[:]), Method: "os-release",
	}}, true
}

func parseOSRelease(data []byte) (string, string, bool) {
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, raw, ok := strings.Cut(line, "=")
		if !ok || key != "ID" && key != "VERSION_ID" {
			continue
		}
		if _, duplicate := values[key]; duplicate {
			return "", "", false
		}
		if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
			raw = raw[1 : len(raw)-1]
		} else if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
			raw = raw[1 : len(raw)-1]
		}
		values[key] = raw
	}
	id, version := values["ID"], values["VERSION_ID"]
	if !knownOSReleaseID(id) || !osReleaseVersion.MatchString(version) {
		return "", "", false
	}
	return id, version, true
}

func knownOSReleaseID(id string) bool {
	switch id {
	case "alpine", "wolfi", "chainguard", "debian", "ubuntu", "fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn", "sles", "opensuse-leap", "opensuse-tumbleweed", "azurelinux", "mariner":
		return true
	}
	return false
}

func setOSPackagePURL(component *model.Component, database string, release osReleaseIdentity) {
	isRPM := false
	for _, name := range rpm.DatabasePaths {
		isRPM = isRPM || name == database
	}
	apkDistro := release.id == "alpine" || release.id == "wolfi" || release.id == "chainguard"
	if database == statusPath && release.id != "debian" && release.id != "ubuntu" ||
		slices.Contains(apk.DatabasePaths, database) && !apkDistro ||
		isRPM && (release.id == "debian" || release.id == "ubuntu" || apkDistro) ||
		component.Name == "" || component.Version == "" {
		return
	}
	qualifiers := packageurl.Qualifiers{{Key: "distro", Value: release.id + "-" + release.version}}
	if component.Platform != "" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "arch", Value: component.Platform})
	}
	typ := "apk"
	name, version := strings.ToLower(component.Name), component.Version
	if database == statusPath {
		typ = "deb"
	}
	if isRPM {
		typ, name = "rpm", component.Name
		if epoch, remainder, found := strings.Cut(version, ":"); found {
			qualifiers = append(qualifiers, packageurl.Qualifier{Key: "epoch", Value: epoch})
			version = remainder
		}
	}
	component.PURL = packageurl.NewPackageURL(typ, release.id, name, version, qualifiers, "").ToString()
	component.PURLBasis = "ecosystem_inferred"
	component.Evidence = append(component.Evidence, release.evidence)
}

type layerChange struct {
	usrAliases               map[string]bool
	systemFiles              map[string]imageSystemFile
	systemLimited            bool
	projectFiles             map[string]imageProjectFile
	projectLimited           bool
	omittedGradle            omittedGradleLocks
	files                    map[string]databaseChange
	osReleases               map[string]osReleaseChange
	dpkgLists                map[string]dpkgFileListState
	dpkgNodeListLimited      bool
	dpkgELFLimited           bool
	python                   map[string][]byte
	pythonBundles            pythonBundleLayer
	setuptoolsVendor         map[string][]byte
	pythonEggRequirements    map[string]pythonEggRequirementsState
	pipVendor                map[string][]byte
	composerInstalled        map[string]composerInstalledState
	condaMetadata            map[string]condaMetadataState
	composerPackageManifests map[string]composerPackageManifestState
	composerPackageLimited   bool
	dotnetDeps               map[string]dotnetDepsState
	dotnetAssemblies         map[string]dotnetAssemblyState
	dotnetAssemblyLimited    bool
	node                     map[string][]byte
	nodeLinks                map[string]string
	nodePackagePaths         map[string]struct{}
	nodePathRemovals         map[string]struct{}
	rubySpecs                map[string][]byte
	rDescriptions            map[string][]byte
	wordpressHeaders         map[string][]byte
	rStartup                 map[string][]byte
	java                     map[string]javaArchiveState
	elfBinaries              map[string]elfBinaryState
	goLimited                bool
	rustBinaries             map[string]rustAuditableState
	rustLimited              bool
	bunBinary                *bunBinaryState
	denoBinaries             map[string]denoBinaryState
	httpdBinary              *httpdBinaryState
	haproxyBinary            *haproxyBinaryState
	memcachedBinary          *memcachedBinaryState
	micromambaBinary         *micromambaBinaryState
	phpCLIBinary             *phpCLIBinaryState
	phpFPMBinary             *phpFPMBinaryState
	postgresBinary           *postgresBinaryState
	redisBinary              *redisBinaryState
	pythonRuntimes           map[string]pythonRuntimeState
	pythonRuntimeLimited     bool
	rubyRuntimes             map[string]rubyRuntimeState
	rubyRuntimeLimited       bool
	rubyPlatformConfigs      map[string]rubyPlatformConfigState
	nodeRuntimeBinaries      map[string]nodeRuntimeBinaryState
	nodeRuntimeHeader        *nodeRuntimeHeaderState
	directoryEntries         []string
	whiteouts                []string
}

func scanLayer(layout string, item descriptor, diffID string, relevantLanguagePaths map[string]bool, existingNodeLinks map[string]string, project, architecture string, rLibraryRoots []rLibraryRoot, startupPaths map[string]string) (layerChange, string, error) {
	if !sha256Digest.MatchString(diffID) || item.Size > maxLayerBytes {
		return layerChange{}, "", errors.New("invalid OCI layer size or diff ID")
	}
	file, err := blobPath(layout, item)
	if err != nil {
		return layerChange{}, "", err
	}
	f, err := os.Open(file)
	if err != nil {
		return layerChange{}, "", err
	}
	defer f.Close()
	layer, err := openLayerStream(f, item, diffID)
	if err != nil {
		return layerChange{}, "", err
	}
	defer layer.close()
	reader := layer.reader
	change := layerChange{nodeRuntimeBinaries: make(map[string]nodeRuntimeBinaryState), files: map[string]databaseChange{}, osReleases: map[string]osReleaseChange{}, dpkgLists: map[string]dpkgFileListState{}, python: map[string][]byte{}, setuptoolsVendor: map[string][]byte{}, pythonEggRequirements: map[string]pythonEggRequirementsState{}, pipVendor: map[string][]byte{}, composerInstalled: map[string]composerInstalledState{}, condaMetadata: map[string]condaMetadataState{}, composerPackageManifests: map[string]composerPackageManifestState{}, dotnetDeps: map[string]dotnetDepsState{}, dotnetAssemblies: map[string]dotnetAssemblyState{}, node: map[string][]byte{}, nodeLinks: map[string]string{}, rubySpecs: map[string][]byte{}, rDescriptions: map[string][]byte{}, wordpressHeaders: map[string][]byte{}, rStartup: map[string][]byte{}, java: map[string]javaArchiveState{}, elfBinaries: map[string]elfBinaryState{}, rustBinaries: map[string]rustAuditableState{}, pythonRuntimes: map[string]pythonRuntimeState{}, rubyRuntimes: map[string]rubyRuntimeState{}, rubyPlatformConfigs: map[string]rubyPlatformConfigState{}}
	change.denoBinaries = map[string]denoBinaryState{}
	change.nodePackagePaths = map[string]struct{}{}
	change.nodePathRemovals = map[string]struct{}{}
	change.projectFiles = map[string]imageProjectFile{}
	change.systemFiles = map[string]imageSystemFile{}
	systemBytes := 0
	projectBudgets := newImageProjectBudgets()
	seenDatabase := map[string]bool{}
	seenDPKGLists := map[string]bool{}
	parentReplaced := map[string]bool{}
	nonDirectoryPaths := map[string]bool{}
	entries := 0
	pythonBytes := 0
	var dpkgListFiles, dpkgListBytes [2]int
	pythonEggBytes := 0
	pythonEggLines := 0
	pipVendorBytes := 0
	composerInstalledBytes := 0
	condaMetadataBytes := 0
	composerPackageBytes := 0
	dotnetDepsBytes := 0
	var assemblyBuffer []byte
	dotnetBudget := dotnetLayerBudget{assembly: maxDotnetAssemblyLayerBytes, sdk: maxDotnetSDKReserveBytes}
	nodeBytes := 0
	pendingNodeLinks := map[string]string{}
	rubyBytes := 0
	rBytes := 0
	javaBytes := 0
	var elfBudget layerELFBudget
	goFiles := 0
	pythonRuntimeBytes := 0
	rubyRuntimeBytes := 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return layerChange{}, "", err
		}
		entries++
		if entries > maxLayerEntries {
			return layerChange{}, "", errors.New("OCI layer has too many entries")
		}
		name, err := cleanLayerTarPath(header.Name)
		if err != nil {
			return layerChange{}, "", err
		}
		if name == "." {
			continue
		}
		switch name {
		case "bin", "sbin", "lib", "lib64":
			if change.usrAliases == nil {
				change.usrAliases = map[string]bool{}
			}
			change.usrAliases[name] = header.Typeflag == tar.TypeSymlink && path.Clean(strings.TrimPrefix(header.Linkname, "/")) == "usr/"+name
		}
		if _, found := existingNodeLinks[name]; found {
			change.nodeLinks[name] = ""
		}
		if _, found := change.nodeLinks[name]; found {
			change.nodeLinks[name] = ""
		}
		if header.Typeflag == tar.TypeSymlink && npm.IsInstalledPackageLinkPath(name) {
			change.nodeLinks[name] = header.Linkname
			if header.Linkname == "" {
				change.nodeLinks[name] = "\x00" // Retain the invalid link for coverage reporting.
			}
			if len(change.nodeLinks) > maxNodePackageLinks {
				return layerChange{}, "", errors.New("OCI layer has too many Node package links")
			}
		}
		if header.Typeflag != tar.TypeDir {
			nonDirectoryPaths[name] = true
			if relevantLanguagePaths[name] {
				change.nodePathRemovals[name] = struct{}{}
			}
		} else if relevantLanguagePaths[name] {
			change.directoryEntries = append(change.directoryEntries, name)
		}
		recordNodePackagePaths(change.nodePackagePaths, name)
		if len(change.nodePackagePaths) > maxNodePackagePaths {
			return layerChange{}, "", errors.New("OCI layer has too many installed Node package paths")
		}
		base := path.Base(name)
		if strings.HasPrefix(base, ".wh.") {
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size != 0 {
				return layerChange{}, "", errors.New("invalid OCI whiteout entry")
			}
			if base == ".wh." {
				return layerChange{}, "", errors.New("invalid OCI whiteout")
			}
			deletedPath := path.Join(path.Dir(name), strings.TrimPrefix(base, ".wh."))
			if base == ".wh..wh..opq" {
				deletedPath = path.Dir(name)
			}
			if relevantLanguagePaths[deletedPath] {
				change.whiteouts = append(change.whiteouts, deletedPath)
				change.nodePathRemovals[deletedPath] = struct{}{}
			}
			for _, target := range trackedDatabasePaths {
				if ancestorOfTarget(deletedPath, target) {
					update := change.files[target]
					update.deleted = true
					change.files[target] = update
				}
			}
			for _, target := range osReleasePaths {
				if ancestorOfTarget(deletedPath, target) {
					update := change.osReleases[target]
					update.deleted = true
					change.osReleases[target] = update
				}
			}
			continue
		}
		trackedRelease := false
		for _, target := range osReleasePaths {
			if name == target {
				trackedRelease = true
				update := change.osReleases[target]
				update.present = true
				update.data, update.link = nil, ""
				if (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) && header.Size <= maxOSReleaseBytes {
					update.data, err = io.ReadAll(io.LimitReader(reader, maxOSReleaseBytes+1))
					if err != nil || len(update.data) != int(header.Size) {
						return layerChange{}, "", errors.New("invalid OCI os-release entry")
					}
				} else if header.Typeflag == tar.TypeSymlink {
					update.link = header.Linkname
				}
				change.osReleases[target] = update
			} else if ancestorOfTarget(name, target) && header.Typeflag != tar.TypeDir {
				update := change.osReleases[target]
				update.deleted = true
				update.present = false
				update.data, update.link = nil, ""
				change.osReleases[target] = update
			}
		}
		if trackedRelease {
			continue
		}
		if isImageSystemFile(name) {
			fileLimit := imageSystemFileLimit(name)
			if relevantLanguagePaths[name] {
				change.whiteouts = append(change.whiteouts, name)
			}
			if _, duplicate := change.systemFiles[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI system metadata: %s", name)
			}
			if len(change.systemFiles) >= maxImageSystemFiles {
				change.systemLimited = true
				continue
			}
			state := imageSystemFile{}
			switch {
			case isJavaRuntimeMetadataPath(name) && path.Base(name) == "javac" && header.Mode&0111 == 0:
				state.status = "not_executable"
			case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
				state.status = "unsupported"
			case header.Size < 0 || header.Size > fileLimit || int64(systemBytes)+header.Size > maxImageSystemTotal:
				state.status = "limited"
				change.systemLimited = true
			default:
				state.data, err = io.ReadAll(io.LimitReader(reader, fileLimit+1))
				if err != nil || len(state.data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI system metadata size")
				}
				systemBytes += len(state.data)
			}
			change.systemFiles[name] = state
			continue
		}
		if isImageProjectFile(name) {
			budget := projectBudgets.forPath(name)
			if relevantLanguagePaths[name] {
				change.whiteouts = append(change.whiteouts, name)
			}
			if _, duplicate := change.projectFiles[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI project file: %s", name)
			}
			if budget.filesLeft == 0 {
				change.omittedGradle.record(name)
				change.projectLimited = true
				continue
			}
			state := imageProjectFile{}
			switch {
			case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
				state.status = "unsupported"
			case header.Size < 0 || header.Size > int64(budget.fileLimit) || header.Size > int64(budget.bytesLeft):
				state.status = "limited"
			default:
				state.data, err = io.ReadAll(io.LimitReader(reader, int64(budget.fileLimit)+1))
				if err != nil || len(state.data) != int(header.Size) {
					return layerChange{}, "", fmt.Errorf("invalid OCI project file: %s", name)
				}
			}
			budget.filesLeft--
			budget.bytesLeft -= len(state.data)
			change.projectFiles[name] = state
			continue
		}
		if header.Typeflag != tar.TypeDir && (isDPKGInfoListPath(name) || isDPKGChecksumPath(name)) {
			if seenDPKGLists[name] {
				return layerChange{}, "", fmt.Errorf("duplicate OCI dpkg file list entry: %s", name)
			}
			seenDPKGLists[name] = true
			if relevantLanguagePaths[name] {
				change.whiteouts = append(change.whiteouts, name)
			}
			kind := 0
			if isDPKGChecksumPath(name) {
				kind = 1
			}
			dpkgListFiles[kind]++
			limited := header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA ||
				header.Size < 0 || header.Size > maxDPKGInfoListBytes ||
				dpkgListFiles[kind] > maxDPKGInfoListFiles ||
				int64(dpkgListBytes[kind])+header.Size > maxDPKGInfoListLayerBytes
			var state dpkgFileListState
			if !limited {
				// Count bytes read even if a record exceeds the line limit.
				dpkgListBytes[kind] += int(header.Size)
				state, err = readDPKGFileList(reader, header.Size, kind == 1)
				limited = errors.Is(err, errDPKGInfoLineLimit)
				if err != nil && !limited {
					return layerChange{}, "", fmt.Errorf("invalid OCI dpkg file list entry: %w", err)
				}
			}
			if limited {
				if kind == 0 {
					change.dpkgNodeListLimited = true
				}
				change.dpkgELFLimited = true
				continue
			}
			change.dpkgLists[name] = state
			continue
		}
		if header.Typeflag != tar.TypeDir && python.IsInstalledEggRequirementsPath(name) {
			if _, duplicate := change.pythonEggRequirements[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI installed Python egg-info requirements entry: %s", name)
			}
			state := pythonEggRequirementsState{}
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
				state.status = "unsupported"
			} else if header.Size > python.MaxEggRequirementsBytes {
				state.status = "oversized"
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, python.MaxEggRequirementsBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI installed Python egg-info requirements entry")
				}
				lines := strings.Count(string(data), "\n")
				if len(data) == 0 || data[len(data)-1] != '\n' {
					lines++
				}
				if lines > python.MaxEggRequirementsLines || pythonEggBytes+len(data) > maxPythonEggRequirementsTotal || pythonEggLines+lines > maxPythonEggRequirementsLinesTotal {
					state.status = "limited"
				} else {
					state.data = data
					state.lines = lines
					pythonEggBytes += len(data)
					pythonEggLines += lines
				}
			}
			change.pythonEggRequirements[name] = state
			if len(change.pythonEggRequirements) > maxPythonMetadataFiles {
				return layerChange{}, "", errors.New("OCI layer has too many installed Python egg-info requirements files")
			}
			continue
		}
		if isPipVendorPath(name) {
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > maxPipVendorBytes {
				return layerChange{}, "", fmt.Errorf("unsupported OCI pip vendor manifest entry: %s", name)
			}
			if _, duplicate := change.pipVendor[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI pip vendor manifest entry: %s", name)
			}
			data, err := io.ReadAll(io.LimitReader(reader, maxPipVendorBytes+1))
			if err != nil || len(data) > maxPipVendorBytes {
				return layerChange{}, "", errors.New("OCI pip vendor manifest exceeded size limit")
			}
			change.pipVendor[name] = data
			pipVendorBytes += len(data)
			if len(change.pipVendor) > maxPipVendorFiles || pipVendorBytes > maxPipVendorFiles*maxPipVendorBytes {
				return layerChange{}, "", errors.New("OCI layer has too much pip vendor metadata")
			}
			continue
		}
		if conda.IsInstalledMetadataPath(name) {
			if _, duplicate := change.condaMetadata[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI Conda package record: %s", name)
			}
			state := condaMetadataState{}
			switch {
			case header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink:
				state.status = "link_unresolved"
			case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
				state.status = "unsupported"
			case header.Size > conda.MaxInstalledMetadataBytes:
				state.status = "oversized"
			default:
				data, err := io.ReadAll(io.LimitReader(reader, conda.MaxInstalledMetadataBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Conda package record")
				}
				state.data = data
				condaMetadataBytes += len(data)
			}
			change.condaMetadata[name] = state
			if len(change.condaMetadata) > maxCondaMetadataFiles || condaMetadataBytes > maxCondaMetadataTotal {
				return layerChange{}, "", errors.New("OCI layer has too much Conda package metadata")
			}
			continue
		}
		if composer.IsInstalledManifestPath(name) {
			if _, duplicate := change.composerInstalled[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI Composer installed manifest entry: %s", name)
			}
			state := composerInstalledState{}
			switch {
			case header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink:
				state.status = "link_unresolved"
			case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
				state.status = "unsupported"
			case header.Size > composer.MaxInstalledJSONBytes:
				state.status = "oversized"
			default:
				data, err := io.ReadAll(io.LimitReader(reader, composer.MaxInstalledJSONBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Composer installed manifest entry")
				}
				state.data = data
				composerInstalledBytes += len(data)
			}
			change.composerInstalled[name] = state
			if len(change.composerInstalled) > maxComposerInstalledFiles || composerInstalledBytes > maxComposerInstalledTotal {
				return layerChange{}, "", errors.New("OCI layer has too much Composer installed metadata")
			}
			continue
		}
		if path.Base(name) == "composer.json" {
			if _, duplicate := change.composerPackageManifests[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI Composer package manifest entry: %s", name)
			}
			state := composerPackageManifestState{}
			switch {
			case header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink:
				state.status = "link_unresolved"
			case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
				state.status = "unsupported"
			case header.Size > maxComposerPackageJSONBytes:
				state.status = "oversized"
			case int64(composerPackageBytes)+header.Size > maxComposerPackageLayerBytes:
				state.status = "scan_limited"
				change.composerPackageLimited = true
			default:
				data, err := io.ReadAll(io.LimitReader(reader, maxComposerPackageJSONBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Composer package manifest entry")
				}
				composerPackageBytes += len(data)
				state = inspectComposerPackageManifest(data)
			}
			if len(change.composerPackageManifests) < maxComposerPackageFiles {
				change.composerPackageManifests[name] = state
			} else {
				change.composerPackageLimited = true
			}
			continue
		}
		if nuget.IsDepsManifestPath(name) {
			if _, duplicate := change.dotnetDeps[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI .NET deps manifest entry: %s", name)
			}
			state := dotnetDepsState{}
			switch {
			case header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink:
				state.status = "link_unresolved"
			case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
				state.status = "unsupported"
			case header.Size > nuget.MaxDepsJSONBytes:
				state.status = "oversized"
			default:
				data, err := io.ReadAll(io.LimitReader(reader, nuget.MaxDepsJSONBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI .NET deps manifest entry")
				}
				state.data = data
				dotnetDepsBytes += len(data)
			}
			change.dotnetDeps[name] = state
			if len(change.dotnetDeps) > maxDotnetDepsFiles || dotnetDepsBytes > maxDotnetDepsTotal {
				return layerChange{}, "", errors.New("OCI layer has too much .NET deps metadata")
			}
			continue
		}
		if strings.HasSuffix(strings.ToLower(path.Base(name)), ".dll") {
			if _, found := change.dotnetAssemblies[name]; !found && len(change.dotnetAssemblies) >= maxDotnetAssemblyFiles {
				change.dotnetAssemblyLimited = true
			} else {
				state := dotnetAssemblyState{}
				switch {
				case header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink:
					state.status = "link_unresolved"
				case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
					state.status = "unsupported"
				case header.Size > maxDotnetAssemblyBytes:
					state.status = "oversized"
				case !dotnetBudget.reserve(name, header.Size):
					state.status = "scan_limited"
					change.dotnetAssemblyLimited = true
				default:
					// Inspection returns only strings and a digest. Reuse the largest
					// buffer in this layer instead of allocating one for every DLL.
					if int64(cap(assemblyBuffer)) < header.Size {
						assemblyBuffer = make([]byte, int(header.Size))
					}
					data := assemblyBuffer[:int(header.Size)]
					if _, err := io.ReadFull(reader, data); err != nil {
						return layerChange{}, "", errors.New("invalid OCI .NET assembly entry")
					}
					state = inspectDotnetAssembly(data)
				}
				change.dotnetAssemblies[name] = state
			}
			if relevantLanguagePaths[name] && header.Typeflag != tar.TypeDir {
				change.whiteouts = append(change.whiteouts, name)
			}
			continue
		}
		if header.Typeflag != tar.TypeDir && python.IsInstalledMetadataPath(name) {
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > python.MaxInstalledMetadataBytes {
				return layerChange{}, "", fmt.Errorf("unsupported OCI installed Python metadata entry: %s", name)
			}
			if _, duplicate := change.python[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI installed Python metadata entry: %s", name)
			}
			data, err := io.ReadAll(io.LimitReader(reader, python.MaxInstalledMetadataBytes+1))
			if err != nil || len(data) > python.MaxInstalledMetadataBytes {
				return layerChange{}, "", errors.New("OCI installed Python metadata exceeded size limit")
			}
			change.python[name] = data
			pythonBytes += len(data)
			if len(change.python) > maxPythonMetadataFiles || pythonBytes > maxPythonMetadataTotal {
				return layerChange{}, "", errors.New("OCI layer has too much installed Python metadata")
			}
			continue
		}
		if header.Typeflag != tar.TypeDir && isSetuptoolsVendorMetadataPath(name) {
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > python.MaxInstalledMetadataBytes {
				return layerChange{}, "", fmt.Errorf("unsupported OCI setuptools vendor metadata entry: %s", name)
			}
			if _, duplicate := change.setuptoolsVendor[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI setuptools vendor metadata entry: %s", name)
			}
			data, err := io.ReadAll(io.LimitReader(reader, python.MaxInstalledMetadataBytes+1))
			if err != nil || len(data) > python.MaxInstalledMetadataBytes {
				return layerChange{}, "", errors.New("OCI setuptools vendor metadata exceeded size limit")
			}
			change.setuptoolsVendor[name] = data
			pythonBytes += len(data)
			if len(change.python)+len(change.setuptoolsVendor) > maxPythonMetadataFiles || pythonBytes > maxPythonMetadataTotal {
				return layerChange{}, "", errors.New("OCI layer has too much Python metadata")
			}
			continue
		}
		if header.Typeflag != tar.TypeDir && isPythonBundlePath(name) {
			if err := change.pythonBundles.read(reader, header, name); err != nil {
				return layerChange{}, "", err
			}
			continue
		}
		if npm.IsInstalledPackagePath(name) {
			if _, duplicate := change.node[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI installed Node package manifest entry: %s", name)
			}
			var data []byte
			if header.Typeflag == tar.TypeLink {
				target, err := cleanLayerTarPath(header.Linkname)
				if err != nil || target == name || !nonDirectoryPaths[target] {
					return layerChange{}, "", fmt.Errorf("invalid OCI Node manifest hardlink: %s", name)
				}
				// An installed target may already have been captured, or be another
				// pending link. Collapse the latter to its original archive member.
				if original, ok := pendingNodeLinks[target]; ok {
					target = original
				}
				if content, ok := change.node[target]; ok {
					data = content
				} else {
					pendingNodeLinks[name] = target
				}
			} else {
				data, err = readNodeManifest(reader, header)
				if err != nil {
					return layerChange{}, "", err
				}
			}
			change.node[name] = data
			nodeBytes += len(data)
			if len(change.node) > maxNodeMetadataFiles || nodeBytes > maxNodeMetadataTotal {
				return layerChange{}, "", errors.New("OCI layer has too much installed Node package metadata")
			}
			continue
		}
		if isInstalledRubySpecPath(name) {
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > maxRubySpecBytes {
				return layerChange{}, "", fmt.Errorf("unsupported OCI installed Ruby gemspec entry: %s", name)
			}
			if _, duplicate := change.rubySpecs[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI installed Ruby gemspec entry: %s", name)
			}
			data, err := io.ReadAll(io.LimitReader(reader, maxRubySpecBytes+1))
			if err != nil || len(data) != int(header.Size) {
				return layerChange{}, "", errors.New("invalid OCI installed Ruby gemspec entry")
			}
			change.rubySpecs[name] = data
			rubyBytes += len(data)
			if len(change.rubySpecs) > maxRubySpecFiles || rubyBytes > maxRubySpecTotal {
				return layerChange{}, "", errors.New("OCI layer has too much installed Ruby gemspec metadata")
			}
			continue
		}
		startupFile := false
		for _, file := range startupPaths {
			if name == file {
				startupFile = true
				break
			}
		}
		if startupFile {
			if _, duplicate := change.rStartup[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI R startup file: %s", name)
			}
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > maxRStartupBytes {
				change.rStartup[name] = nil
				continue
			}
			data, err := io.ReadAll(io.LimitReader(reader, maxRStartupBytes+1))
			if err != nil || len(data) != int(header.Size) {
				return layerChange{}, "", errors.New("invalid OCI R startup file")
			}
			change.rStartup[name] = data
			continue
		}
		if _, _, _, candidate := wordpress.InstalledPath(name); candidate {
			if _, duplicate := change.wordpressHeaders[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI WordPress plugin header: %s", name)
			}
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
				change.wordpressHeaders[name] = nil
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, wordpress.HeaderBytes))
				if err != nil {
					return layerChange{}, "", errors.New("invalid OCI WordPress plugin header")
				}
				change.wordpressHeaders[name] = data
			}
			if len(change.wordpressHeaders) > wordpress.MaxFiles {
				return layerChange{}, "", errors.New("OCI layer has too many WordPress plugin headers")
			}
			continue
		}
		knownRDescription := isInstalledRDescriptionPath(name, rLibraryRoots)
		if knownRDescription || len(startupPaths) > 0 && isPotentialRDescriptionPath(name) {
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > maxRDescriptionBytes {
				if !knownRDescription {
					change.rDescriptions[name] = nil
					continue
				}
				return layerChange{}, "", fmt.Errorf("unsupported OCI installed R DESCRIPTION entry: %s", name)
			}
			if _, duplicate := change.rDescriptions[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI installed R DESCRIPTION entry: %s", name)
			}
			data, err := io.ReadAll(io.LimitReader(reader, maxRDescriptionBytes+1))
			if err != nil || len(data) != int(header.Size) {
				return layerChange{}, "", errors.New("invalid OCI installed R DESCRIPTION entry")
			}
			if knownRDescription || bytes.Contains(data, []byte("Built:")) {
				change.rDescriptions[name] = data
				rBytes += len(data)
			}
			if len(change.rDescriptions) > maxRDescriptionFiles || rBytes > maxRDescriptionTotal {
				return layerChange{}, "", errors.New("OCI layer has too much installed R DESCRIPTION metadata")
			}
			continue
		}
		if isJavaArchivePath(name) {
			if _, duplicate := change.java[name]; duplicate {
				return layerChange{}, "", fmt.Errorf("duplicate OCI Java archive entry: %s", name)
			}
			if header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink {
				change.java[name] = javaArchiveState{status: "link_unresolved"}
			} else if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
				if header.Size > javaarchive.MaxInstalledArchiveBytes {
					change.java[name] = javaArchiveState{status: "oversized"}
				} else {
					data, err := io.ReadAll(io.LimitReader(reader, javaarchive.MaxInstalledArchiveBytes+1))
					if err != nil || len(data) > javaarchive.MaxInstalledArchiveBytes {
						return layerChange{}, "", errors.New("OCI Java archive exceeded size limit")
					}
					change.java[name] = javaArchiveState{data: data}
					javaBytes += len(data)
					if javaBytes > maxJavaArchiveTotal {
						return layerChange{}, "", errors.New("OCI layer Java archives exceeded size limit")
					}
				}
			}
			if len(change.java) > maxJavaArchiveFiles {
				return layerChange{}, "", errors.New("OCI layer has too many Java archives")
			}
			if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
				continue
			}
		}
		for _, target := range trackedDatabasePaths {
			if name == target {
				if seenDatabase[target] || header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > maxDatabaseBytes {
					return layerChange{}, "", fmt.Errorf("unsupported or duplicate OCI database entry: %s", target)
				}
				seenDatabase[target] = true
				update := change.files[target]
				update.present = true
				update.data, err = io.ReadAll(io.LimitReader(reader, maxDatabaseBytes+1))
				if err != nil || len(update.data) > maxDatabaseBytes {
					return layerChange{}, "", errors.New("OCI package database exceeded size limit")
				}
				change.files[target] = update
			} else if ancestorOfTarget(name, target) && header.Typeflag != tar.TypeDir {
				if header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink {
					if header.Typeflag != tar.TypeSymlink || !allowedDatabaseParentLink(name, header.Linkname) {
						return layerChange{}, "", fmt.Errorf("OCI package database path has an unsupported link: %s", name)
					}
				}
				update := change.files[target]
				update.deleted = true
				change.files[target] = update
				parentReplaced[target] = true
			}
		}
		if isPythonRuntimeLibraryPath(name) && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			switch {
			case header.Size > maxPythonRuntimeBytes:
				change.pythonRuntimes[name] = pythonRuntimeState{status: "oversized"}
			case int64(pythonRuntimeBytes)+header.Size > maxPythonRuntimeLayerBytes:
				change.pythonRuntimeLimited = true
			default:
				data, err := io.ReadAll(io.LimitReader(reader, maxPythonRuntimeBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Python runtime library entry")
				}
				pythonRuntimeBytes += len(data)
				input := "oci:" + item.Digest + "!/" + name
				runtimeDoc, recognized, err := inspectPythonRuntimeLibrary(data, input, project, name)
				if err != nil {
					change.pythonRuntimes[name] = pythonRuntimeState{status: "invalid"}
				} else if recognized {
					change.pythonRuntimes[name] = pythonRuntimeState{document: runtimeDoc}
				}
			}
			if relevantLanguagePaths[name] {
				change.whiteouts = append(change.whiteouts, name)
			}
			continue
		}
		if isRubyRuntimeLibraryPath(name) && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			switch {
			case header.Size > maxRubyRuntimeBytes:
				change.rubyRuntimes[name] = rubyRuntimeState{status: "oversized"}
			case int64(rubyRuntimeBytes)+header.Size > maxRubyRuntimeLayerBytes:
				change.rubyRuntimeLimited = true
			default:
				data, err := io.ReadAll(io.LimitReader(reader, maxRubyRuntimeBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Ruby runtime library entry")
				}
				rubyRuntimeBytes += len(data)
				input := "oci:" + item.Digest + "!/" + name
				runtimeDoc, err := inspectRubyRuntimeLibrary(data, input, project, name, architecture)
				if err != nil {
					change.rubyRuntimes[name] = rubyRuntimeState{status: "invalid"}
				} else {
					change.rubyRuntimes[name] = rubyRuntimeState{document: runtimeDoc}
				}
			}
			if relevantLanguagePaths[name] {
				change.whiteouts = append(change.whiteouts, name)
			}
			continue
		}
		if isRubyPlatformConfigPath(name) && header.Typeflag != tar.TypeDir {
			if _, duplicate := change.rubyPlatformConfigs[name]; duplicate || len(change.rubyPlatformConfigs) >= maxRubyPlatformConfigs {
				return layerChange{}, "", fmt.Errorf("duplicate or excessive OCI Ruby platform config entry: %s", name)
			}
			state := rubyPlatformConfigState{}
			switch {
			case header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA:
				state.status = "invalid"
			case header.Size < 0 || header.Size > maxRubyPlatformConfigBytes:
				state.status = "oversized"
			default:
				data, err := io.ReadAll(io.LimitReader(reader, maxRubyPlatformConfigBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Ruby platform config entry")
				}
				var line int
				state.platform, line, err = inspectRubyPlatformConfig(data, name, architecture)
				if err != nil {
					state.status = "invalid"
				} else {
					hash := sha256.Sum256(data)
					state.evidence = model.Evidence{Collector: "ruby-rbconfig", InputPath: "oci:" + item.Digest + "!/" + name, InputDigest: "sha256:" + hex.EncodeToString(hash[:]), Line: line, Pointer: "RbConfig::CONFIG/arch", Method: "runtime-platform-configuration"}
				}
			}
			change.rubyPlatformConfigs[name] = state
			if relevantLanguagePaths[name] {
				change.whiteouts = append(change.whiteouts, name)
			}
			continue
		}
		if name == postgresBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.postgresBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI PostgreSQL executable entry")
			}
			if header.Size > maxPostgresBinaryBytes {
				change.postgresBinary = &postgresBinaryState{status: "oversized"}
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, maxPostgresBinaryBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI PostgreSQL executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectPostgresBinary(data, input, project, name)
				if err != nil {
					change.postgresBinary = &postgresBinaryState{status: "invalid"}
				} else {
					change.postgresBinary = &postgresBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == redisBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.redisBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI Redis executable entry")
			}
			if header.Size > maxRedisBinaryBytes {
				change.redisBinary = &redisBinaryState{status: "oversized"}
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, maxRedisBinaryBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Redis executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectRedisBinary(data, input, project, name)
				if err != nil {
					change.redisBinary = &redisBinaryState{status: "invalid"}
				} else {
					change.redisBinary = &redisBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == bunBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.bunBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI Bun executable entry")
			}
			if header.Size > maxBunBinaryBytes {
				change.bunBinary = &bunBinaryState{status: "oversized"}
			} else {
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectBunBinary(reader, header.Size, input, project)
				if errors.Is(err, errBunBinaryIO) {
					return layerChange{}, "", err
				}
				if err != nil {
					change.bunBinary = &bunBinaryState{status: "invalid"}
				} else {
					change.bunBinary = &bunBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == httpdBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.httpdBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI httpd executable entry")
			}
			if header.Size > maxHTTPDBinaryBytes {
				change.httpdBinary = &httpdBinaryState{status: "oversized"}
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, maxHTTPDBinaryBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI httpd executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectHTTPDBinary(data, input, project, architecture)
				if err != nil {
					change.httpdBinary = &httpdBinaryState{status: "invalid"}
				} else {
					change.httpdBinary = &httpdBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == haproxyBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.haproxyBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI HAProxy executable entry")
			}
			if header.Size < 0 {
				return layerChange{}, "", errors.New("invalid OCI HAProxy executable size")
			}
			if header.Size > maxHAProxyBinaryBytes {
				change.haproxyBinary = &haproxyBinaryState{status: "oversized"}
			} else {
				data := make([]byte, int(header.Size))
				if _, err := io.ReadFull(reader, data); err != nil {
					return layerChange{}, "", errors.New("invalid OCI HAProxy executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectHAProxyBinary(data, input, project, architecture)
				if err != nil {
					change.haproxyBinary = &haproxyBinaryState{status: "invalid"}
				} else {
					change.haproxyBinary = &haproxyBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == memcachedBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.memcachedBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI Memcached executable entry")
			}
			if header.Size > maxMemcachedBinaryBytes {
				change.memcachedBinary = &memcachedBinaryState{status: "oversized"}
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, maxMemcachedBinaryBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Memcached executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectMemcachedBinary(data, input, project, architecture)
				if err != nil {
					change.memcachedBinary = &memcachedBinaryState{status: "invalid"}
				} else {
					change.memcachedBinary = &memcachedBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == micromambaBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.micromambaBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI micromamba executable entry")
			}
			if header.Size > maxMicromambaBinaryBytes {
				change.micromambaBinary = &micromambaBinaryState{status: "oversized"}
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, maxMicromambaBinaryBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI micromamba executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectMicromambaBinary(data, input, project, architecture)
				if err != nil {
					change.micromambaBinary = &micromambaBinaryState{status: "invalid"}
				} else {
					change.micromambaBinary = &micromambaBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == phpCLIBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.phpCLIBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI PHP CLI executable entry")
			}
			if header.Size < 0 {
				return layerChange{}, "", errors.New("invalid OCI PHP CLI executable size")
			}
			if header.Size > maxPHPBinaryBytes {
				change.phpCLIBinary = &phpCLIBinaryState{status: "oversized"}
			} else {
				data := make([]byte, int(header.Size))
				if _, err := io.ReadFull(reader, data); err != nil {
					return layerChange{}, "", errors.New("invalid OCI PHP CLI executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectPHPCLIBinary(data, input, project, architecture)
				if err != nil {
					change.phpCLIBinary = &phpCLIBinaryState{status: "invalid"}
				} else {
					change.phpCLIBinary = &phpCLIBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == phpFPMBinaryPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.phpFPMBinary != nil {
				return layerChange{}, "", errors.New("duplicate OCI PHP FPM executable entry")
			}
			if header.Size < 0 {
				return layerChange{}, "", errors.New("invalid OCI PHP FPM executable size")
			}
			if header.Size > maxPHPBinaryBytes {
				change.phpFPMBinary = &phpFPMBinaryState{status: "oversized"}
			} else {
				data := make([]byte, int(header.Size))
				if _, err := io.ReadFull(reader, data); err != nil {
					return layerChange{}, "", errors.New("invalid OCI PHP FPM executable entry")
				}
				input := "oci:" + item.Digest + "!/" + name
				binaryDoc, err := inspectPHPFPMBinary(data, input, project, architecture)
				if err != nil {
					change.phpFPMBinary = &phpFPMBinaryState{status: "invalid"}
				} else {
					change.phpFPMBinary = &phpFPMBinaryState{document: binaryDoc}
				}
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if (name == nodeRuntimeBinaryPath || name == distrolessNodeBinaryPath) && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if _, exists := change.nodeRuntimeBinaries[name]; exists {
				return layerChange{}, "", errors.New("duplicate OCI Node runtime executable entry")
			}
			if header.Mode&0111 == 0 {
				change.nodeRuntimeBinaries[name] = nodeRuntimeBinaryState{status: "not_executable"}
			} else if header.Size > maxNodeRuntimeBytes {
				change.nodeRuntimeBinaries[name] = nodeRuntimeBinaryState{status: "oversized"}
			} else {
				source := "oci:" + item.Digest + "!/" + name
				state, err := inspectNodeRuntimeBinary(reader, header.Size, source)
				if err != nil {
					return layerChange{}, "", err
				}
				change.nodeRuntimeBinaries[name] = state
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		if name == nodeRuntimeHeaderPath && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if change.nodeRuntimeHeader != nil {
				return layerChange{}, "", errors.New("duplicate OCI Node runtime version header entry")
			}
			if header.Size > maxNodeHeaderBytes {
				change.nodeRuntimeHeader = &nodeRuntimeHeaderState{status: "header_invalid"}
			} else {
				data, err := io.ReadAll(io.LimitReader(reader, maxNodeHeaderBytes+1))
				if err != nil || len(data) != int(header.Size) {
					return layerChange{}, "", errors.New("invalid OCI Node runtime version header entry")
				}
				source := "oci:" + item.Digest + "!/" + name
				state := inspectNodeRuntimeHeader(data, source)
				change.nodeRuntimeHeader = &state
			}
			change.whiteouts = append(change.whiteouts, name)
			continue
		}
		var denoArch string
		if isDenoInstallPath(name) {
			if len(change.denoBinaries) >= maxGoBinaryFiles {
				return layerChange{}, "", errors.New("OCI layer has too many Deno executable candidates")
			}
			change.whiteouts = append(change.whiteouts, name)
			if _, exists := change.denoBinaries[name]; exists {
				return layerChange{}, "", errors.New("duplicate OCI Deno executable entry")
			}
			if (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) && header.Mode&0111 != 0 {
				status := "invalid"
				if header.Size > maxDenoBinaryBytes {
					status = "oversized"
				} else {
					denoArch = architecture
				}
				change.denoBinaries[name] = denoBinaryState{status: status}
			}
		}
		systemDeno := denoArch != "" && (name == "bin/deno" || name == "usr/bin/deno" || name == "usr/local/bin/deno")
		if (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) && header.Size >= 4 && !seenDatabase[name] {
			payload, err := captureRustcFile(reader, name, header.Size, header.Mode&0111 != 0, &change, &systemBytes)
			if err != nil {
				return layerChange{}, "", err
			}
			var magic [4]byte
			if _, err := io.ReadFull(payload, magic[:]); err != nil {
				return layerChange{}, "", err
			}
			if isELFMagic(magic[:]) {
				if !systemDeno {
					goFiles++
				}
				switch {
				case header.Size > maxOCIELFBytes:
					change.rustLimited = true
					hasMagic, err := hasGoBuildInfoMagic(payload, header.Size-4)
					if err != nil {
						return layerChange{}, "", err
					}
					if hasMagic {
						change.elfBinaries[name] = elfBinaryState{status: "oversized"}
					}
				case !systemDeno && (goFiles > maxGoBinaryFiles || !elfBudget.reserve(header.Size)):
					change.goLimited = true
					change.rustLimited = true
					if denoArch != "" {
						change.denoBinaries[name] = denoBinaryState{status: "scan_limited"}
					}
				case header.Size > maxGoBinaryBytes:
					input := "oci:" + item.Digest + "!/" + name
					inspected, err := inspectLargeELFBinaries(magic[:], payload, header.Size, input, project, name, denoArch)
					if err != nil {
						return layerChange{}, "", err
					}
					if denoArch != "" {
						change.denoBinaries[name] = inspected.deno
					}
					if inspected.goError != nil {
						status := "invalid"
						if errors.Is(inspected.goError, errGoBinaryModuleLimit) {
							status = "scan_limited"
						}
						change.elfBinaries[name] = elfBinaryState{status: status}
					} else if inspected.goRecognized {
						change.elfBinaries[name] = elfBinaryState{document: inspected.goDocument}
					}
					if inspected.rustError != nil && inspected.rustRecognized {
						status := "invalid"
						if errors.Is(inspected.rustError, errRustAuditLegacy) {
							status = "legacy_ambiguous"
						}
						change.rustBinaries[name] = rustAuditableState{status: status}
					} else if inspected.rustRecognized {
						change.rustBinaries[name] = rustAuditableState{document: inspected.rustDocument}
					}
				default:
					data := make([]byte, int(header.Size))
					copy(data, magic[:])
					if _, err := io.ReadFull(payload, data[len(magic):]); err != nil {
						return layerChange{}, "", err
					}
					input := "oci:" + item.Digest + "!/" + name
					if denoArch != "" {
						state, err := inspectDenoReader(bytes.NewReader(data), header.Size, fmt.Sprintf("%x", sha256.Sum256(data)), input, project, denoArch, name)
						if err != nil {
							return layerChange{}, "", err
						}
						change.denoBinaries[name] = state
					}
					binaryDoc, recognized, err := inspectGoBinary(data, input, project, name)
					if err != nil {
						status := "invalid"
						if errors.Is(err, errGoBinaryModuleLimit) {
							status = "scan_limited"
						}
						change.elfBinaries[name] = elfBinaryState{status: status}
					} else {
						standalone, ok := inspectStandaloneELF(data, input, project, name, architecture, header.Mode&0111 != 0, recognized)
						if ok {
							standalone.recordLegacyDigests(data)
						}
						if recognized {
							standalone.document = binaryDoc
						}
						if recognized || ok {
							change.elfBinaries[name] = standalone
						}
					}
					rustDoc, rustRecognized, rustErr := inspectRustAuditableBinary(data, input, project, name)
					if rustErr != nil && rustRecognized {
						status := "invalid"
						if errors.Is(rustErr, errRustAuditLegacy) {
							status = "legacy_ambiguous"
						}
						change.rustBinaries[name] = rustAuditableState{status: status}
					} else if rustRecognized {
						change.rustBinaries[name] = rustAuditableState{document: rustDoc}
					}
				}
			}
		}
		if relevantLanguagePaths[name] && (header.Typeflag != tar.TypeDir || isRustcLauncherPath(name) || isRustcDriverPath(name)) {
			change.whiteouts = append(change.whiteouts, name)
		}
	}
	for target := range parentReplaced {
		if seenDatabase[target] {
			return layerChange{}, "", fmt.Errorf("OCI layer replaces database parent directory and %s together", target)
		}
	}
	for name := range change.nodePackagePaths {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				delete(change.nodePackagePaths, name)
				break
			}
		}
	}
	for name := range change.projectFiles {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains project file beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.systemFiles {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI system metadata beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.pythonBundles.files {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				change.pythonBundles.limited = true
				break
			}
		}
	}
	for _, metadata := range []map[string][]byte{change.python, change.pipVendor, change.node, change.rubySpecs, change.rDescriptions, change.wordpressHeaders, change.rStartup} {
		for name := range metadata {
			for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
				if nonDirectoryPaths[ancestor] {
					return layerChange{}, "", fmt.Errorf("OCI layer contains installed metadata beneath a non-directory entry: %s", ancestor)
				}
			}
		}
	}
	for name := range change.composerInstalled {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Composer metadata beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.condaMetadata {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Conda metadata beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.composerPackageManifests {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Composer package metadata beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.dotnetAssemblies {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains .NET assembly beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.java {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Java archive beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.elfBinaries {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains ELF binary beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.pythonRuntimes {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Python runtime library beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.rubyRuntimes {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Ruby runtime library beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.rubyPlatformConfigs {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Ruby platform config beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.postgresBinary != nil {
		for ancestor := path.Dir(postgresBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains PostgreSQL executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.redisBinary != nil {
		for ancestor := path.Dir(redisBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Redis executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.bunBinary != nil {
		for ancestor := path.Dir(bunBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Bun executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for name := range change.denoBinaries {
		for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Deno executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.httpdBinary != nil {
		for ancestor := path.Dir(httpdBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains httpd executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.haproxyBinary != nil {
		for ancestor := path.Dir(haproxyBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains HAProxy executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.memcachedBinary != nil {
		for ancestor := path.Dir(memcachedBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains Memcached executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.micromambaBinary != nil {
		for ancestor := path.Dir(micromambaBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains micromamba executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.phpCLIBinary != nil {
		for ancestor := path.Dir(phpCLIBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains PHP CLI executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	if change.phpFPMBinary != nil {
		for ancestor := path.Dir(phpFPMBinaryPath); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				return layerChange{}, "", fmt.Errorf("OCI layer contains PHP FPM executable beneath a non-directory entry: %s", ancestor)
			}
		}
	}
	for _, target := range osReleasePaths {
		for ancestor := path.Dir(target); ancestor != "."; ancestor = path.Dir(ancestor) {
			if nonDirectoryPaths[ancestor] {
				update := change.osReleases[target]
				update.deleted = true
				update.present = false
				update.data, update.link = nil, ""
				change.osReleases[target] = update
			}
		}
	}
	if len(change.nodeRuntimeBinaries) > 0 || change.nodeRuntimeHeader != nil {
		for _, name := range []string{nodeRuntimeBinaryPath, distrolessNodeBinaryPath, nodeRuntimeHeaderPath} {
			_, binary := change.nodeRuntimeBinaries[name]
			if !binary && (name != nodeRuntimeHeaderPath || change.nodeRuntimeHeader == nil) {
				continue
			}
			for ancestor := path.Dir(name); ancestor != "."; ancestor = path.Dir(ancestor) {
				if nonDirectoryPaths[ancestor] {
					return layerChange{}, "", fmt.Errorf("OCI layer contains Node runtime file beneath a non-directory entry: %s", ancestor)
				}
			}
		}
	}
	if err := layer.verify(); err != nil {
		return layerChange{}, "", err
	}
	if len(pendingNodeLinks) > 0 {
		if err := readNodeHardlinkTargets(f, item, diffID, pendingNodeLinks, change.node, nodeBytes); err != nil {
			return layerChange{}, "", err
		}
	}
	return change, file, nil
}

func cleanTarPath(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 || strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "\\\x00") {
		return "", errors.New("unsafe OCI layer path")
	}
	for _, segment := range strings.Split(raw, "/") {
		if segment == ".." {
			return "", errors.New("unsafe OCI layer path")
		}
	}
	return path.Clean(raw), nil
}

// Linux layer names may contain literal backslashes (for example systemd's
// escaped unit names). They are not separators in the image's POSIX paths.
// Archive member names remain subject to the stricter cleanTarPath check.
func cleanLayerTarPath(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 || strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\x00') {
		return "", errors.New("unsafe OCI layer path")
	}
	for _, segment := range strings.Split(raw, "/") {
		if segment == ".." {
			return "", errors.New("unsafe OCI layer path")
		}
	}
	return path.Clean(raw), nil
}

func ancestorOfTarget(candidate, target string) bool {
	return candidate == "." || candidate == target || strings.HasPrefix(target, candidate+"/")
}

func isJavaArchivePath(name string) bool {
	base := strings.ToLower(path.Base(name))
	return len(base) > 4 && (strings.HasSuffix(base, ".jar") || strings.HasSuffix(base, ".war"))
}

func allowedDatabaseParentLink(name, target string) bool {
	if len(target) == 0 || len(target) > 4096 || strings.ContainsAny(target, "\\\x00") {
		return false
	}
	parents := map[string]bool{}
	for _, database := range rpm.DatabasePaths {
		parents[path.Dir(database)] = true
	}
	resolved := strings.TrimPrefix(target, "/")
	if !strings.HasPrefix(target, "/") {
		resolved = path.Join(path.Dir(name), target)
	}
	resolved = path.Clean(resolved)
	if name == "lib" && resolved == "usr/lib" {
		return true
	}
	if !parents[name] {
		return false
	}
	return resolved != name && parents[resolved] && resolved != ".." && !strings.HasPrefix(resolved, "../")
}
