package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/python"
	"github.com/Pirikara/Ravel/internal/model"
)

// collectRepositoryPythonInstalled reads distribution records, not package code
// or package-local manifests. Declarations remain separate input occurrences.
func collectRepositoryPythonInstalled(directory, project string, recursive, includeTestVendor bool) (model.Document, bool, error) {
	const maxEntries = 500_000
	const maxFiles = 5000
	const maxBytes = 64 << 20
	scanRoot, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return model.Document{}, false, err
	}
	scanRoot, err = filepath.Abs(scanRoot)
	if err != nil {
		return model.Document{}, false, err
	}
	root, err := os.OpenRoot(scanRoot)
	if err != nil {
		return model.Document{}, false, err
	}
	defer root.Close()
	doc := common.NewDocument(directory, project, "python-installed", nil)
	var records []python.InstalledRecord
	entries, files, totalBytes := 0, 0, 0
	issue := func(name string) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_installed_metadata_unscanned", Scope: name})
	}
	read := func(name string, limit int, optional bool) ([]byte, error) {
		relative, err := filepath.Rel(scanRoot, name)
		if err != nil || !filepath.IsLocal(relative) {
			return nil, fmt.Errorf("installed metadata outside scan scope")
		}
		info, err := root.Lstat(relative)
		if optional && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		files++
		if files > maxFiles {
			return nil, fmt.Errorf("installed Python metadata exceeds %d files", maxFiles)
		}
		doc.Sources = append(doc.Sources, name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
			issue(name)
			return nil, nil
		}
		file, err := root.Open(relative)
		if err != nil {
			issue(name)
			return nil, nil
		}
		defer file.Close()
		opened, err := file.Stat()
		if err != nil || !opened.Mode().IsRegular() || opened.Size() > int64(limit) {
			issue(name)
			return nil, nil
		}
		if int64(totalBytes)+opened.Size() > maxBytes {
			return nil, fmt.Errorf("installed Python metadata exceeds %d bytes", maxBytes)
		}
		data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
		if err != nil || len(data) > limit {
			issue(name)
			return nil, nil
		}
		totalBytes += len(data)
		if totalBytes > maxBytes {
			return nil, fmt.Errorf("installed Python metadata exceeds %d bytes", maxBytes)
		}
		return data, nil
	}
	collectEnvironment := func(environment string) error {
		children, err := os.ReadDir(environment)
		if err != nil {
			issue(environment)
			return nil
		}
		for _, child := range children {
			entries++
			if entries > maxEntries {
				return fmt.Errorf("installed Python discovery exceeds %d entries", maxEntries)
			}
			name := filepath.Join(environment, child.Name())
			if child.IsDir() && strings.HasSuffix(child.Name(), ".dist-info") {
				name = filepath.Join(name, "METADATA")
			} else if child.IsDir() && strings.HasSuffix(child.Name(), ".egg-info") {
				name = filepath.Join(name, "PKG-INFO")
			} else if !strings.HasSuffix(child.Name(), ".egg-info") {
				continue
			}
			metadataPath := filepath.ToSlash(name)
			if !python.IsInstalledMetadataPath(metadataPath) {
				continue
			}
			data, err := read(name, python.MaxInstalledMetadataBytes, false)
			if err != nil {
				return err
			}
			if data == nil {
				continue
			}
			installed, err := python.CollectInstalledMetadata(data, name, project, metadataPath)
			if err != nil {
				issue(name)
				continue
			}
			if strings.HasSuffix(metadataPath, ".dist-info/METADATA") {
				sidecar := filepath.Join(filepath.Dir(name), "direct_url.json")
				direct, err := read(sidecar, common.MaxPythonDirectURLBytes, true)
				if err != nil {
					return err
				}
				if direct != nil {
					evidence := common.Evidence(sidecar, "python-direct-url", "/url", direct)
					evidence.Method = "installed-source-record"
					origin, code := common.PythonDirectURL(direct, installed.Components[0].ID, evidence)
					if code != "" {
						installed.Coverage.Issues = append(installed.Coverage.Issues, model.Issue{Code: code, Name: installed.Components[0].Name, Scope: sidecar})
					} else {
						installed.Components[0].Evidence = append(installed.Components[0].Evidence, evidence)
						installed.Origins = append(installed.Origins, origin)
						issues := installed.Coverage.Issues[:0]
						for _, prior := range installed.Coverage.Issues {
							if prior.Code != "distribution_source_unavailable" || prior.Scope != origin.Occurrence {
								issues = append(issues, prior)
							}
						}
						installed.Coverage.Issues = append(issues, model.Issue{Code: "installed_distribution_origin_unverified", Name: installed.Components[0].Name, Scope: sidecar})
					}
				}
			}
			doc.Components = append(doc.Components, installed.Components...)
			doc.Edges = append(doc.Edges, installed.Edges...)
			doc.Origins = append(doc.Origins, installed.Origins...)
			doc.Development = append(doc.Development, installed.Development...)
			for _, i := range installed.Coverage.Issues {
				if i.Code != "declared_dependencies_unresolved" {
					doc.Coverage.Issues = append(doc.Coverage.Issues, i)
				}
			}
			record := python.InstalledRecord{Component: installed.Components[0], Metadata: data, MetadataPath: metadataPath}
			if strings.HasSuffix(metadataPath, ".egg-info/PKG-INFO") {
				sidecar := filepath.Join(filepath.Dir(name), "requires.txt")
				requirements, err := read(sidecar, python.MaxEggRequirementsBytes, true)
				if err != nil {
					return err
				}
				if requirements != nil {
					record.EggRequirements = requirements
					record.EggRequirementsEvidence = common.Evidence(sidecar, "python-egg-info", "", requirements)
					record.EggRequirementsEvidence.Method = "installed-requirements"
				}
			}
			records = append(records, record)
		}
		return nil
	}
	err = filepath.WalkDir(scanRoot, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		entries++
		if entries > maxEntries {
			return fmt.Errorf("installed Python discovery exceeds %d entries", maxEntries)
		}
		if !entry.IsDir() {
			return nil
		}
		if entry.Name() == "site-packages" || entry.Name() == "dist-packages" {
			if err := collectEnvironment(name); err != nil {
				return err
			}
			return filepath.SkipDir
		}
		if name == scanRoot {
			return nil
		}
		if !recursive {
			return filepath.SkipDir
		}
		if isTestVendorDirectory(entry.Name()) {
			if !includeTestVendor {
				return filepath.SkipDir
			}
			return nil
		}
		switch entry.Name() {
		case ".git", ".hg", ".svn", "node_modules", ".pnpm-store", ".yarn", ".gradle", "target", "build", "dist", "Pods", "__pycache__", ".cache", "obj":
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return model.Document{}, false, err
	}
	python.LinkInstalledRequirements(&doc, records)
	common.Finalize(&doc)
	return doc, len(doc.Components) > 0 || len(doc.Coverage.Issues) > 0, nil
}
