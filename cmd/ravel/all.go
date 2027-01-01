package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/apk"
	"github.com/Pirikara/Ravel/internal/collectors/bun"
	"github.com/Pirikara/Ravel/internal/collectors/bundler"
	"github.com/Pirikara/Ravel/internal/collectors/cabal"
	"github.com/Pirikara/Ravel/internal/collectors/cargo"
	"github.com/Pirikara/Ravel/internal/collectors/cocoapods"
	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/composer"
	"github.com/Pirikara/Ravel/internal/collectors/conan"
	"github.com/Pirikara/Ravel/internal/collectors/condalock"
	"github.com/Pirikara/Ravel/internal/collectors/deno"
	"github.com/Pirikara/Ravel/internal/collectors/dpkg"
	"github.com/Pirikara/Ravel/internal/collectors/githubactions"
	"github.com/Pirikara/Ravel/internal/collectors/gomod"
	"github.com/Pirikara/Ravel/internal/collectors/gradle"
	"github.com/Pirikara/Ravel/internal/collectors/helm"
	"github.com/Pirikara/Ravel/internal/collectors/javaarchive"
	"github.com/Pirikara/Ravel/internal/collectors/julia"
	"github.com/Pirikara/Ravel/internal/collectors/maven"
	"github.com/Pirikara/Ravel/internal/collectors/mix"
	"github.com/Pirikara/Ravel/internal/collectors/npm"
	"github.com/Pirikara/Ravel/internal/collectors/nuget"
	"github.com/Pirikara/Ravel/internal/collectors/oci"
	"github.com/Pirikara/Ravel/internal/collectors/pixi"
	"github.com/Pirikara/Ravel/internal/collectors/pnpm"
	"github.com/Pirikara/Ravel/internal/collectors/pub"
	"github.com/Pirikara/Ravel/internal/collectors/python"
	"github.com/Pirikara/Ravel/internal/collectors/rebar"
	"github.com/Pirikara/Ravel/internal/collectors/renv"
	"github.com/Pirikara/Ravel/internal/collectors/rpm"
	"github.com/Pirikara/Ravel/internal/collectors/runtimeversion"
	"github.com/Pirikara/Ravel/internal/collectors/sbt"
	"github.com/Pirikara/Ravel/internal/collectors/shards"
	"github.com/Pirikara/Ravel/internal/collectors/stack"
	"github.com/Pirikara/Ravel/internal/collectors/swiftpm"
	"github.com/Pirikara/Ravel/internal/collectors/wordpress"
	"github.com/Pirikara/Ravel/internal/collectors/yarn"
	"github.com/Pirikara/Ravel/internal/merge"
	"github.com/Pirikara/Ravel/internal/model"
)

var staticManagers = []string{
	"bundler", "gemspec", "github-actions", "helm", "npm", "bun", "deno", "swiftpm", "nuget", "uv", "pylock",
	"requirements", "pnpm", "poetry", "yarn", "cargo", "composer", "conan", "cocoapods",
	"pipenv", "pdm", "go", "pub", "gradle", "maven", "sbt", "mix", "rebar", "shards", "cabal", "stack", "julia", "renv", "conda-lock", "pixi", "pyproject", "dpkg", "apk", "rpm", "oci",
}

// runScanAll scans static manager inputs at the directory root, and nested
// subprojects when requested. It does not execute package managers.
func runScanAll(path, format, output, report string, strict, recursive, includeTestVendor, includeBinaries, includeArchives, progress bool, options ...documentOptions) int {
	info, err := os.Stat(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	if !info.IsDir() {
		fmt.Fprintln(os.Stderr, "ravel: --all requires a directory")
		return 2
	}
	if report == "-" || report != "" && samePath(output, report) {
		fmt.Fprintln(os.Stderr, "ravel: output and report must be distinct files")
		return 2
	}
	path = filepath.Clean(path)
	var inputs []model.Document
	var nugetRepo nuget.Repository
	var skipped []model.Issue
	var observed []string
	var wordpressFiles []string
	runtimeDeclarations := runtimeversion.Result{}
	project := filepath.Base(filepath.Clean(path))
	directories := []string{path}
	if recursive {
		directories, err = scanDirectories(path, includeTestVendor)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 1
		}
	}
	for _, directory := range directories {
		pluginFiles, err := wordpress.Files(directory)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 1
		}
		for _, file := range pluginFiles {
			if _, _, _, installed := wordpress.InstalledPath(filepath.ToSlash(file)); directory == path || installed {
				wordpressFiles = append(wordpressFiles, file)
				if len(wordpressFiles) > wordpress.MaxFiles {
					fmt.Fprintln(os.Stderr, "ravel: too many WordPress plugin headers")
					return 1
				}
			}
		}
		foundRuntime := runtimeversion.CollectDirectory(directory)
		runtimeDeclarations.Requirements = append(runtimeDeclarations.Requirements, foundRuntime.Requirements...)
		runtimeDeclarations.Tools = append(runtimeDeclarations.Tools, foundRuntime.Tools...)
		runtimeDeclarations.Sources = append(runtimeDeclarations.Sources, foundRuntime.Sources...)
		runtimeDeclarations.Issues = append(runtimeDeclarations.Issues, foundRuntime.Issues...)
		foundManagers := map[string]bool{}
		pixiPyproject := false
		chosenJS, ignoredJS, err := selectedJSManager(directory)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 2
		}
		if chosenJS != "" {
			observed = append(observed, filepath.Join(directory, "package.json"))
		}
		for _, ignored := range ignoredJS {
			if samePath(output, ignored.Scope) || report != "" && samePath(report, ignored.Scope) {
				fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite a lockfile")
				return 2
			}
		}
		skipped = append(skipped, ignoredJS...)
		for _, manager := range staticManagers {
			if manager == "pyproject" && (foundManagers["uv"] || foundManagers["pylock"] || foundManagers["poetry"] || foundManagers["pipenv"] || foundManagers["pdm"] || foundManagers["requirements"] || pixiPyproject) {
				continue
			}
			if chosenJS != "" && isJSManager(manager) && manager != chosenJS {
				continue
			}
			var locks []string
			var requirements []string
			if manager == "bundler" {
				locks, err = matchingLockFiles(directory, isBundlerLockName)
			} else if manager == "uv" {
				locks, err = matchingLockFiles(directory, python.IsUVLockName)
				if err != nil {
					fmt.Fprintln(os.Stderr, "ravel: uv:", err)
					return 1
				}
			} else if manager == "nuget" {
				locks, err = nugetFiles(directory, true)
				if err != nil {
					fmt.Fprintln(os.Stderr, "ravel:", err)
					return 1
				}
			} else if manager == "requirements" {
				locks, err = requirementsFiles(directory)
				requirements = locks
				if len(locks) > 1 {
					for _, input := range locks[1:] {
						if samePath(output, input) || report != "" && samePath(report, input) {
							fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite an input")
							return 2
						}
					}
					locks = locks[:1]
				}
			} else if manager == "gemspec" {
				locks, err = gemspecFiles(directory)
			} else if manager == "github-actions" {
				locks, err = workflowFiles(directory)
			} else if manager == "gradle" {
				var shadowed []string
				locks, shadowed, err = gradleLockFiles(directory)
				if err != nil {
					fmt.Fprintln(os.Stderr, "ravel: Gradle:", err)
					return 1
				}
				observed = append(observed, shadowed...)
			} else {
				var lock string
				lock, _, err = selectLock(directory, true, manager)
				if err == nil {
					locks = []string{lock}
				}
			}
			if err != nil {
				if manager == "pylock" && strings.Contains(err.Error(), "multiple pylock files") || manager == "rpm" && strings.Contains(err.Error(), "multiple RPM databases") || manager == "cabal" && strings.Contains(err.Error(), "multiple Cabal freeze files") || manager == "stack" && strings.Contains(err.Error(), "multiple Stack lockfiles") || manager == "julia" && strings.Contains(err.Error(), "multiple Julia manifests") || manager == "sbt" && strings.Contains(err.Error(), "multiple sbt lockfiles") || manager == "conda-lock" && strings.Contains(err.Error(), "multiple conda-lock files") {
					fmt.Fprintln(os.Stderr, "ravel:", err)
					return 2
				}
				continue
			}
			for _, lock := range locks {
				if manager == "cargo" && filepath.Base(lock) == "Cargo.toml" || manager == "gradle" && (filepath.Base(lock) == "build.gradle" || filepath.Base(lock) == "build.gradle.kts") || manager == "swiftpm" && filepath.Base(lock) == "Package.swift" {
					skipped = append(skipped, model.Issue{Code: "collector_skipped_requires_resolve", Name: manager, Scope: lock})
					continue
				}
				if samePath(output, lock) || report != "" && samePath(report, lock) {
					fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite an input")
					return 2
				}
				var doc model.Document
				var err error
				if manager == "requirements" {
					project := filepath.Base(filepath.Clean(directory))
					if recursive && inTestVendorTree(path, lock, includeTestVendor) {
						var ok bool
						doc, ok = collectTestRequirements(requirements, project, &skipped, &observed)
						if !ok {
							continue
						}
					} else {
						doc, err = python.CollectRequirementsFiles(requirements, project)
					}
				} else if manager == "nuget" {
					doc, err = nugetRepo.Collect(lock, filepath.Base(directory), path)
				} else if manager == "maven" && filepath.Base(lock) == "pom.xml" {
					doc, err = maven.CollectPOMWithin(lock, filepath.Base(directory), path)
				} else {
					doc, err = collectStatic(manager, lock, filepath.Base(filepath.Clean(directory)))
				}
				if err != nil {
					if recursive && inTestVendorTree(path, lock, includeTestVendor) {
						skipped = append(skipped, invalidTestInput(manager, lock, err))
						continue
					}
					fmt.Fprintf(os.Stderr, "ravel: %s: %v\n", manager, err)
					return 1
				}
				for _, source := range doc.Sources {
					if manager == "pixi" && filepath.Base(source) == "pyproject.toml" {
						pixiPyproject = true
					}
					if samePath(output, source) || report != "" && samePath(report, source) {
						fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite an included input")
						return 2
					}
				}
				inputs = append(inputs, doc)
				// A script lock is independent of a sibling Python project.
				if manager != "uv" || filepath.Base(lock) == "uv.lock" {
					foundManagers[manager] = true
				}
			}
		}
		foundJS := foundManagers["npm"] || foundManagers["pnpm"] || foundManagers["yarn"] || foundManagers["bun"] || foundManagers["deno"]
		foundPython := foundManagers["uv"] || foundManagers["pylock"] || foundManagers["poetry"] || foundManagers["pipenv"] || foundManagers["pdm"] || foundManagers["requirements"] || foundManagers["pyproject"] || pixiPyproject
		for _, manifest := range []struct {
			name    string
			covered bool
		}{
			{"package.json", foundJS},
			{"pyproject.toml", foundPython},
			{"Package.swift", foundManagers["swiftpm"]},
		} {
			if !manifest.covered {
				candidate := filepath.Join(directory, manifest.name)
				if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
					skipped = append(skipped, model.Issue{Code: "collector_skipped_missing_lockfile", Name: manifest.name, Scope: candidate})
				}
			}
		}
	}
	if len(wordpressFiles) > 0 {
		doc, err := wordpress.CollectFiles(wordpressFiles, project)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 1
		}
		for _, source := range doc.Sources {
			if samePath(output, source) || report != "" && samePath(report, source) {
				fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite a plugin input")
				return 2
			}
		}
		inputs = append(inputs, doc)
	}
	installedPython, foundInstalledPython, err := collectRepositoryPythonInstalled(path, project, recursive, includeTestVendor)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	if foundInstalledPython {
		for _, source := range installedPython.Sources {
			if samePath(output, source) || report != "" && samePath(report, source) {
				fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite installed metadata")
				return 2
			}
		}
		inputs = append(inputs, installedPython)
	}
	if includeBinaries {
		binaries, err := repositoryGoBinaryCandidates(path, includeTestVendor)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 1
		}
		for _, binary := range binaries {
			if samePath(output, binary) || report != "" && samePath(report, binary) {
				fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite an input")
				return 2
			}
			relative, _ := filepath.Rel(path, binary)
			doc, recognized, err := oci.CollectGoBinaryFile(binary, project, relative)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ravel: skipped Go binary %s: %v\n", binary, err)
				skipped = append(skipped, model.Issue{Code: "collector_skipped_binary", Name: "go-binary", Scope: binary})
				continue
			}
			if recognized {
				inputs = append(inputs, doc)
			}
		}
	}
	if includeArchives {
		archives, err := repositoryArchiveCandidates(path, includeTestVendor)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 1
		}
		for _, archive := range archives {
			if samePath(output, archive.path) || report != "" && samePath(report, archive.path) {
				fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite an input")
				return 2
			}
			var doc model.Document
			var collectErr error
			switch archive.manager {
			case "deb-archive":
				doc, collectErr = dpkg.CollectArchive(archive.path, project)
			case "rpm-archive":
				doc, collectErr = rpm.CollectArchive(archive.path, project)
			case "java-archive":
				doc, collectErr = javaarchive.Collect(archive.path, project)
			case "ruby-gem":
				doc, collectErr = bundler.CollectArchive(archive.path, project)
			case "python-sdist":
				doc, collectErr = python.CollectSdist(archive.path, project)
				if errors.Is(collectErr, python.ErrNotSdist) {
					continue
				}
			case "python-egg":
				doc, collectErr = python.CollectEgg(archive.path, project)
			case "python-wheel":
				doc, collectErr = python.CollectWheel(archive.path, project)
			case "npm-archive":
				doc, collectErr = npm.CollectArchive(archive.path, project)
			case "nuget-archive":
				doc, collectErr = nuget.CollectArchive(archive.path, project)
			}
			if collectErr != nil {
				fmt.Fprintf(os.Stderr, "ravel: skipped archive %s: %v\n", archive.path, collectErr)
				skipped = append(skipped, model.Issue{Code: "collector_skipped_invalid_input", Name: archive.manager, Scope: archive.path})
				continue
			}
			// Both collectors emit bundled children only after identifying the outer package.
			if (archive.manager == "npm-archive" || archive.manager == "python-egg") && (len(doc.Components) == 0 || doc.Components[0].Kind != "package") {
				skipped = append(skipped, model.Issue{Code: "collector_skipped_unidentified_archive", Name: archive.manager, Scope: archive.path})
				continue
			}
			inputs = append(inputs, doc)
		}
	}
	if recursive {
		inputs = nugetRepo.Reconcile(inputs)
	}
	gitDiff := len(options) > 0 && options[0].gitDiff
	empty := len(inputs) == 0 && !runtimeDeclarations.HasDeclarations()
	if empty && !gitDiff {
		fmt.Fprintln(os.Stderr, "ravel: no statically scannable inputs found; Go, Cargo, Gradle, and SwiftPM manifests without lock data require --resolve --allow-exec in a separate scan")
		return 2
	}
	doc := common.NewDocument(path, project, "runtime", nil)
	if len(inputs) > 0 {
		doc = inputs[0]
	} else {
		doc.Coverage.GraphState = "unknown"
		doc.Coverage.OriginState = "unknown"
	}
	if empty {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "no_static_inputs"})
	}
	if len(inputs) > 1 || gitDiff && len(inputs) > 0 {
		if gitDiff {
			for i := range inputs {
				rewriteGitPaths(&inputs[i], path, ".")
			}
		}
		doc, err = merge.Snapshot(project, inputs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 1
		}
	}
	if err := attachRuntimeRequirements(&doc, runtimeDeclarations, output, report); err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	if len(skipped) > 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, skipped...)
		for _, issue := range skipped {
			if issue.Scope != "" {
				observed = append(observed, issue.Scope)
			}
			if strings.HasPrefix(issue.Code, "collector_skipped_") {
				doc.Coverage.GraphState = "partial"
				doc.Coverage.OriginState = "partial"
			}
		}
	}
	seenSources := map[string]bool{doc.Source: true}
	for _, source := range doc.Sources {
		seenSources[source] = true
	}
	for _, source := range observed {
		if samePath(output, source) || report != "" && samePath(report, source) {
			fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite a discovered input")
			return 2
		}
		if !seenSources[source] {
			seenSources[source] = true
			doc.Sources = append(doc.Sources, source)
		}
	}
	if overwritesSource(&doc, output, report) {
		fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite an included input")
		return 2
	}
	markRegistryOverrides(&doc, path)
	attachLocalGit(&doc, path)
	return writeScanResultWithProgress(doc, format, output, report, strict, progress, options...)
}

func isJSManager(manager string) bool {
	switch manager {
	case "npm", "pnpm", "yarn", "bun":
		return true
	}
	return false
}

func selectedJSManager(directory string) (string, []model.Issue, error) {
	locks := map[string]string{}
	for _, manager := range []string{"npm", "pnpm", "yarn", "bun"} {
		if lock, _, err := selectLock(directory, true, manager); err == nil {
			locks[manager] = lock
		}
	}
	if len(locks) <= 1 {
		return "", nil, nil
	}
	data, err := os.ReadFile(filepath.Join(directory, "package.json"))
	if err != nil {
		return "", nil, fmt.Errorf("multiple JavaScript lockfiles in %s; package.json packageManager is required", directory)
	}
	var pkg struct {
		PackageManager string `json:"packageManager"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return "", nil, fmt.Errorf("invalid package.json in %s: %w", directory, err)
	}
	chosen := ""
	for manager := range locks {
		if strings.HasPrefix(pkg.PackageManager, manager+"@") {
			chosen = manager
		}
	}
	if chosen == "" {
		return "", nil, fmt.Errorf("multiple JavaScript lockfiles in %s; packageManager does not select one", directory)
	}
	var ignored []model.Issue
	for _, manager := range []string{"npm", "pnpm", "yarn", "bun"} {
		if manager != chosen && locks[manager] != "" {
			ignored = append(ignored, model.Issue{Code: "manager_lockfile_not_selected", Name: manager, Scope: locks[manager]})
		}
	}
	return chosen, ignored, nil
}

func scanDirectories(root string, includeTestVendor bool) ([]string, error) {
	const maxEntries = 500_000
	dirs := map[string]bool{root: true}
	seen := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		seen++
		if seen > maxEntries {
			return fmt.Errorf("recursive scan exceeds %d entries", maxEntries)
		}
		if entry.IsDir() {
			if path != root {
				if nuget.IsPackageCache(path) {
					project := filepath.Dir(filepath.Dir(path))
					if rel, err := filepath.Rel(root, project); err == nil && filepath.IsLocal(rel) {
						dirs[project] = true
					} else {
						dirs[path] = true
					}
					return filepath.SkipDir
				}
				if entry.Name() == "blobs" {
					if _, err := os.Stat(filepath.Join(filepath.Dir(path), "oci-layout")); err == nil {
						return filepath.SkipDir
					}
				}
				if includeTestVendor && isTestVendorDirectory(entry.Name()) {
					return nil
				}
				switch entry.Name() {
				case ".git", ".hg", ".svn", "node_modules", ".pnpm-store", ".yarn", ".gradle", "target", "build", "dist", "Pods", ".venv", "venv", "__pycache__", ".cache", "testdata", "fixtures", "tmp":
					return filepath.SkipDir
				case "vendor":
					if _, err := os.Stat(filepath.Join(path, "modules.txt")); err == nil {
						dirs[filepath.Dir(path)] = true
					}
					return filepath.SkipDir
				case "obj":
					if _, err := os.Stat(filepath.Join(path, "project.assets.json")); err == nil {
						dirs[filepath.Dir(path)] = true
					}
					return filepath.SkipDir
				}
			}
			return nil
		}
		name := entry.Name()
		if name == "status" && filepath.Base(filepath.Dir(path)) == "dpkg" && filepath.Base(filepath.Dir(filepath.Dir(path))) == "lib" && filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(path)))) == "var" {
			dirs[filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(path))))] = true
		}
		if name == "installed" || name == "installed.adb" {
			if relative, err := filepath.Rel(root, path); err == nil {
				if containing, ok := apk.DatabaseRoot(relative); ok {
					dirs[filepath.Join(root, containing)] = true
				}
			}
		}
		_, _, _, wordpressCandidate := wordpress.InstalledPath(filepath.ToSlash(path))
		if unified, _ := gradle.Legacy(path); unified != "" {
			project := filepath.Dir(unified)
			if rel, err := filepath.Rel(root, project); err == nil && filepath.IsLocal(rel) {
				dirs[project] = true
			}
		} else if directory, ok := runtimeversion.ProjectDirectory(root, path); ok {
			dirs[directory] = true
		} else if recursiveCandidate(name) || isWorkflowPath(path) || wordpressCandidate {
			dirs[filepath.Dir(path)] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	result := make([]string, 0, len(dirs))
	for directory := range dirs {
		result = append(result, directory)
	}
	sort.Strings(result)
	return result, nil
}

func isTestVendorDirectory(name string) bool {
	switch name {
	case "tmp", "fixtures", "testdata", "vendor":
		return true
	}
	return false
}

func repositoryGoBinaryCandidates(root string, includeTestVendor bool) ([]string, error) {
	const maxEntries = 500_000
	const maxCandidates = 10_000
	var candidates []string
	entries := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		entries++
		if entries > maxEntries {
			return fmt.Errorf("binary discovery exceeds %d entries", maxEntries)
		}
		if entry.IsDir() {
			if path == root {
				return nil
			}
			if includeTestVendor && isTestVendorDirectory(entry.Name()) {
				return nil
			}
			switch entry.Name() {
			case ".git", ".hg", ".svn", "node_modules", ".pnpm-store", ".yarn", ".gradle", "target", "build", "dist", "Pods", ".venv", "venv", "__pycache__", ".cache", "testdata", "fixtures", "tmp", "vendor", "obj":
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 && !strings.EqualFold(filepath.Ext(path), ".exe") || info.Size() < 52 || info.Size() > 256<<20 {
			return nil
		}
		if len(candidates) >= maxCandidates {
			return fmt.Errorf("binary discovery exceeds %d executable candidates", maxCandidates)
		}
		candidates = append(candidates, path)
		return nil
	})
	return candidates, err
}

type archiveCandidate struct{ path, manager string }

func repositoryArchiveCandidates(root string, includeTestVendor bool) ([]archiveCandidate, error) {
	const maxEntries = 500_000
	const maxCandidates = 10_000
	var candidates []archiveCandidate
	entries := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		entries++
		if entries > maxEntries {
			return fmt.Errorf("archive discovery exceeds %d entries", maxEntries)
		}
		if entry.IsDir() {
			if path == root {
				return nil
			}
			if includeTestVendor && isTestVendorDirectory(entry.Name()) {
				return nil
			}
			switch entry.Name() {
			case ".git", ".hg", ".svn", "node_modules", ".pnpm-store", ".yarn", ".gradle", "target", "build", "Pods", ".venv", "venv", "__pycache__", ".cache", "testdata", "fixtures", "tmp", "vendor", "obj":
				return filepath.SkipDir
			}
			return nil
		}
		manager := ""
		lower := strings.ToLower(entry.Name())
		switch {
		case strings.HasSuffix(lower, ".deb"), strings.HasSuffix(lower, ".udeb"), strings.HasSuffix(lower, ".ddeb"):
			manager = "deb-archive"
		case strings.HasSuffix(lower, ".rpm"):
			manager = "rpm-archive"
		case strings.HasSuffix(lower, ".jar"), strings.HasSuffix(lower, ".war"):
			manager = "java-archive"
		case strings.HasSuffix(lower, ".gem"):
			manager = "ruby-gem"
		case python.IsSdistName(lower):
			manager = "python-sdist"
		case strings.HasSuffix(lower, ".egg"):
			manager = "python-egg"
		case strings.HasSuffix(lower, ".whl"):
			manager = "python-wheel"
		case strings.HasSuffix(lower, ".nupkg"):
			manager = "nuget-archive"
		case strings.HasSuffix(lower, ".tgz"):
			manager = "npm-archive"
		}
		if manager == "" {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if len(candidates) >= maxCandidates {
			return fmt.Errorf("archive discovery exceeds %d candidates", maxCandidates)
		}
		candidates = append(candidates, archiveCandidate{path: path, manager: manager})
		return nil
	})
	return candidates, err
}

func invalidTestInput(manager, input string, err error) model.Issue {
	fmt.Fprintf(os.Stderr, "ravel: skipped %s: %v\n", input, err)
	return model.Issue{Code: "collector_skipped_invalid_input", Name: manager, Scope: input}
}

// Only requirements errors carry included filesystem inputs. Keep their
// collision checks local to the collector that opened those files.
func collectTestRequirements(files []string, project string, skipped *[]model.Issue, observed *[]string) (model.Document, bool) {
	doc, err := python.CollectRequirementsFiles(files, project)
	if err == nil {
		return doc, true
	}
	remember := func(err error) {
		var failed *python.RequirementsError
		if errors.As(err, &failed) {
			*observed = append(*observed, failed.Inputs...)
		}
	}
	skip := func(file string, err error) {
		remember(err)
		var fileErr *os.PathError
		if errors.As(err, &fileErr) {
			file = fileErr.Path
		}
		*skipped = append(*skipped, invalidTestInput("requirements", file, err))
	}
	if len(files) == 1 {
		skip(files[0], err)
		return model.Document{}, false
	}
	// Retry failed batches individually, then recollect valid entrypoints
	// together so shared includes stay deduplicated.
	remember(err)
	var valid []string
	for _, file := range files {
		if _, err := python.CollectRequirements(file, project); err != nil {
			skip(file, err)
			continue
		}
		valid = append(valid, file)
	}
	if len(valid) == 0 {
		return model.Document{}, false
	}
	doc, err = python.CollectRequirementsFiles(valid, project)
	if err != nil {
		skip(valid[0], err)
		return model.Document{}, false
	}
	return doc, true
}

func inTestVendorTree(root, path string, includeTestVendor bool) bool {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "test" || part == "tests" || includeTestVendor && isTestVendorDirectory(part) {
			return true
		}
	}
	return false
}

func isBundlerLockName(name string) bool {
	if name == "Gemfile.lock" {
		return true
	}
	if !strings.HasPrefix(name, "Gemfile.") || !strings.HasSuffix(name, ".lock") {
		return false
	}
	suffix := strings.TrimSuffix(strings.TrimPrefix(name, "Gemfile."), ".lock")
	if suffix == "" || suffix[0] == '.' || suffix[len(suffix)-1] == '.' {
		return false
	}
	for _, char := range suffix {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' || char == '-' || char == '.' {
			continue
		}
		return false
	}
	return true
}

func matchingLockFiles(directory string, matches func(string) bool) ([]string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var locks []string
	for _, entry := range entries {
		if !matches(entry.Name()) {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			locks = append(locks, path)
		}
	}
	sort.Strings(locks)
	return locks, nil
}

func gemspecFiles(directory string) ([]string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".gemspec") {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			files = append(files, path)
		}
	}
	sort.Strings(files)
	return files, nil
}

func isWorkflowPath(path string) bool {
	name := filepath.Base(path)
	parent := filepath.Dir(path)
	return (strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")) && filepath.Base(parent) == "workflows" && filepath.Base(filepath.Dir(parent)) == ".github"
}

// Project and buildscript locks describe separate configuration inventories.
// Keep superseded files separate so neither output can overwrite them.
func gradleLockFiles(directory string) (active, shadowed []string, err error) {
	for _, name := range []string{"gradle.lockfile", "buildscript-gradle.lockfile"} {
		file := filepath.Join(directory, name)
		info, err := os.Stat(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if info.Mode().IsRegular() {
			active = append(active, file)
		}
	}
	legacy, err := gradle.LegacyFiles(directory)
	if err != nil {
		return nil, nil, err
	}
	migration := gradle.Migration{}
	for _, file := range legacy {
		replaced, err := migration.Superseded(file, os.ReadFile)
		if err != nil {
			return nil, nil, err
		}
		if replaced {
			shadowed = append(shadowed, file)
		} else {
			active = append(active, file)
		}
	}
	modules, err := matchingLockFiles(directory, gradle.IsModuleMetadataName)
	if err != nil {
		return nil, nil, err
	}
	for _, file := range modules {
		if gradle.IsModuleMetadata(file) {
			active = append(active, file)
		}
	}
	if len(active) == 0 {
		for _, name := range []string{"build.gradle", "build.gradle.kts"} {
			file := filepath.Join(directory, name)
			if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
				active = append(active, file)
				break
			}
		}
	}
	return active, shadowed, nil
}

func workflowFiles(directory string) ([]string, error) {
	if filepath.Base(directory) != "workflows" || filepath.Base(filepath.Dir(directory)) != ".github" {
		return nil, nil
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		if isWorkflowPath(path) {
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				files = append(files, path)
			}
		}
	}
	sort.Strings(files)
	return files, nil
}

func recursiveCandidate(name string) bool {
	if nuget.IsProject(name) || isBundlerLockName(name) || python.IsUVLockName(name) || gradle.IsModuleMetadataName(name) ||
		name == gomod.GraphSnapshotFile || name == gomod.SelectionSnapshotFile {
		return true
	}
	switch name {
	case "Chart.lock", "Chart.yaml", "Gemfile.lock", "package-lock.json", "npm-shrinkwrap.json", "bun.lock", "deno.lock", "Package.resolved", "packages.lock.json", "project.assets.json", "packages.config", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "pdm.lock", "go.mod", "go.work", "pubspec.lock", "pubspec.yaml", "gradle.lockfile", "buildscript-gradle.lockfile", "build.gradle", "build.gradle.kts", "dependency-tree.json", "pom.xml", "yarn.lock", "Cargo.lock", "Cargo.toml", "composer.lock", "conan.lock", "mix.lock", "rebar.lock", "shard.lock", "cabal.project.freeze", "Manifest.toml", "JuliaManifest.toml", "renv.lock", "conda-lock.yml", "conda-lock.yaml", "pixi.lock", "Podfile.lock", "package.json", "pyproject.toml", "Package.swift", "oci-layout", ".nvmrc", ".node-version", ".python-version", ".ruby-version", ".tool-versions", "mise.toml", ".mise.toml", "rust-toolchain", "rust-toolchain.toml", "global.json":
		return true
	}
	return isPylockName(name) || isJuliaManifestName(name) || isCondaLockName(name) || strings.HasSuffix(name, ".gemspec") || strings.HasSuffix(name, ".sbt.lock") || strings.HasSuffix(name, ".project.freeze") || strings.HasSuffix(name, ".yaml.lock") || isRequirementsName(name)
}

func collectStatic(manager, lock, project string) (model.Document, error) {
	switch manager {
	case "wordpress":
		return wordpress.Collect(lock, project)
	case "bundler":
		return bundler.Collect(lock, project)
	case "gemspec":
		return bundler.CollectGemspec(lock, project)
	case "helm":
		return helm.Collect(lock, project)
	case "github-actions":
		return githubactions.Collect(lock, project)
	case "npm":
		return npm.Collect(lock, project)
	case "bun":
		return bun.Collect(lock, project)
	case "deno":
		return deno.Collect(lock, project)
	case "swiftpm":
		return swiftpm.Collect(lock, project)
	case "nuget":
		if nuget.IsPackageCache(lock) {
			return nuget.CollectCache(lock, project)
		}
		if nuget.IsProject(lock) {
			return nuget.CollectProject(lock, project, filepath.Dir(lock))
		}
		if filepath.Base(lock) == "project.assets.json" {
			return nuget.CollectAssets(lock, project)
		}
		if filepath.Base(lock) == "packages.config" {
			return nuget.CollectPackagesConfig(lock, project)
		}
		return nuget.Collect(lock, project)
	case "nuget-archive":
		return nuget.CollectArchive(lock, project)
	case "uv":
		return python.CollectUV(lock, project)
	case "pylock":
		return python.CollectPylock(lock, project)
	case "requirements":
		return python.CollectRequirements(lock, project)
	case "pyproject":
		return python.CollectProject(lock, project)
	case "pnpm":
		return pnpm.Collect(lock, project)
	case "poetry":
		return python.CollectPoetry(lock, project)
	case "yarn":
		return yarn.Collect(lock, project)
	case "cargo":
		return cargo.Collect(lock, project)
	case "composer":
		return composer.Collect(lock, project)
	case "conan":
		return conan.Collect(lock, project)
	case "cocoapods":
		return cocoapods.Collect(lock, project)
	case "pipenv":
		return python.CollectPipenv(lock, project)
	case "pdm":
		return python.CollectPDM(lock, project)
	case "go":
		switch filepath.Base(lock) {
		case gomod.GraphSnapshotFile, gomod.SelectionSnapshotFile:
			return gomod.CollectSnapshot(lock, project)
		case "go.mod":
			return gomod.CollectManifest(lock, project)
		}
		return gomod.CollectVendor(lock, project)
	case "pub":
		return pub.Collect(lock, project)
	case "gradle":
		return gradle.Collect(lock, project)
	case "maven":
		if filepath.Base(lock) == "pom.xml" {
			return maven.CollectPOM(lock, project)
		}
		return maven.CollectTree(lock, project)
	case "sbt":
		return sbt.CollectLock(lock, project)
	case "mix":
		return mix.Collect(lock, project)
	case "rebar":
		return rebar.CollectLock(lock, project)
	case "shards":
		return shards.CollectLock(lock, project)
	case "cabal":
		return cabal.CollectFreeze(lock, project)
	case "stack":
		return stack.CollectLock(lock, project)
	case "julia":
		return julia.CollectManifest(lock, project)
	case "renv":
		return renv.CollectLock(lock, project)
	case "conda-lock":
		return condalock.CollectLock(lock, project)
	case "pixi":
		return pixi.CollectLock(lock, project)
	case "dpkg":
		return dpkg.Collect(lock, project)
	case "apk":
		return apk.Collect(lock, project)
	case "rpm":
		return rpm.Collect(lock, project)
	case "oci":
		return oci.Collect(filepath.Dir(lock), project, "")
	}
	return model.Document{}, fmt.Errorf("unsupported manager %s", manager)
}
