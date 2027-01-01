package main

import (
	"os"
	"path/filepath"

	"github.com/Pirikara/Ravel/internal/collectors/nuget"
)

// Restore results take precedence over project declarations. Never silently
// select one project when multiple files share the same directory.
func nugetFiles(dir string, all bool) ([]string, error) {
	files, err := nugetProjectFiles(dir, all)
	if err != nil {
		return nil, err
	}
	if all || len(files) == 0 {
		if cache := nuget.PackageCache(dir); cache != "" {
			files = append(files, cache)
		}
	}
	return files, nil
}

func nugetProjectFiles(dir string, all bool) ([]string, error) {
	var files []string
	for _, name := range []string{"packages.lock.json", "project.assets.json", filepath.Join("obj", "project.assets.json"), "packages.config"} {
		file := filepath.Join(dir, name)
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
			// Legacy packages.config can coexist with independent
			// PackageReference declarations. Keep both in --all.
			if name == "packages.config" && all {
				files = append(files, file)
				break
			}
			return []string{file}, nil
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && nuget.IsProject(entry.Name()) {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	return files, nil
}
