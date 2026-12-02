package main

import (
	"os"
	"path/filepath"
)

// Enumerate conventional requirements entrypoints. Constraints are followed
// only when explicitly referenced; their filenames do not introduce packages.
func requirementsFiles(directory string) ([]string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if !isRequirementsName(entry.Name()) {
			continue
		}
		file := filepath.Join(directory, entry.Name())
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
			files = append(files, file)
		}
	}
	return files, nil
}
