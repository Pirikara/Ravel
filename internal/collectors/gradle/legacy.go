package gradle

import (
	"os"
	"path/filepath"
	"strings"
)

// Legacy identifies only the default per-configuration layout. The returned
// unified lock is scoped to the same project and buildscript context.
func Legacy(file string) (unified, configuration string) {
	name, ok := strings.CutSuffix(filepath.Base(file), ".lockfile")
	if !ok {
		return "", ""
	}
	dir := filepath.Dir(file)
	if filepath.Base(dir) != "dependency-locks" || filepath.Base(filepath.Dir(dir)) != "gradle" {
		return "", ""
	}
	lock := "gradle.lockfile"
	if strings.HasPrefix(name, "buildscript-") {
		lock = "buildscript-gradle.lockfile"
		name = strings.TrimPrefix(name, "buildscript-")
	}
	if name == "" || strings.ContainsAny(name, " \t\r\n,=") {
		return "", ""
	}
	return filepath.Join(filepath.Dir(filepath.Dir(dir)), lock), name
}

// Migration tracks configuration ownership, including explicitly empty
// configurations. Cache each unified file once for a scan of one input tree.
type Migration map[string]map[string]bool

func (m Migration) Superseded(file string, read func(string) ([]byte, error)) (bool, error) {
	unified, config := Legacy(file)
	if unified == "" {
		return false, nil
	}
	claimed, ok := m[unified]
	if !ok {
		data, err := read(unified)
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
		claimed = map[string]bool{}
		for line := range strings.Lines(string(data)) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") {
				continue
			}
			if _, names, found := strings.Cut(line, "="); found {
				for name := range strings.SplitSeq(names, ",") {
					claimed[strings.TrimSpace(name)] = true
				}
			}
		}
		m[unified] = claimed
	}
	return claimed[config], nil
}

// LegacyFiles returns regular lockfiles without following directory links.
func LegacyFiles(project string) ([]string, error) {
	dir := project
	for _, part := range []string{"gradle", "dependency-locks"} {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) || err == nil && !info.IsDir() {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		file := filepath.Join(dir, entry.Name())
		if _, config := Legacy(file); config != "" && entry.Type().IsRegular() {
			files = append(files, file)
		}
	}
	return files, nil
}
