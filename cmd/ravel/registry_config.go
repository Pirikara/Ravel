package main

import (
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/upstream"
	"gopkg.in/yaml.v3"
)

// Read project settings only while scanning local files. Saved SBOM paths
// must never direct a later enrich invocation to read the host filesystem.
func markRegistryOverrides(doc *model.Document, base string) {
	root, err := os.OpenRoot(base)
	if err != nil {
		return
	}
	defer root.Close()
	type location struct{ dir, ecosystem string }
	cache := map[location]bool{}
	for i := range doc.Components {
		c := &doc.Components[i]
		eco := upstream.ComponentKey(*c).Ecosystem
		if c.Kind != "package" || c.RegistryAmbiguous || (eco != "nuget" && eco != "npm") {
			continue
		}
		for _, ev := range c.Evidence {
			dir, err := filepath.Rel(base, filepath.Dir(ev.InputPath))
			if err != nil || !filepath.IsLocal(dir) {
				continue
			}
			for {
				key := location{dir, eco}
				override, ok := cache[key]
				if !ok {
					override = hasRegistryOverride(root, dir, eco)
					cache[key] = override
				}
				if override {
					c.RegistryAmbiguous = true
					break
				}
				if dir == "." {
					break
				}
				dir = filepath.Dir(dir)
			}
			if c.RegistryAmbiguous {
				break
			}
		}
	}
}

func hasRegistryOverride(root *os.Root, dir, eco string) bool {
	names := []string{".npmrc", ".yarnrc.yml"}
	if eco == "nuget" {
		names = []string{"NuGet.Config", "nuget.config", "NuGet.config"}
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		info, err := root.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return true
		}
		file, err := root.Open(path)
		if err != nil {
			return true
		}
		data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
		file.Close()
		if err != nil || len(data) > 1<<20 {
			return true
		}
		if overridesRegistry(eco, name, data) {
			return true
		}
	}
	return false
}

func overridesRegistry(eco, name string, data []byte) bool {
	if eco == "nuget" {
		var config struct {
			Sources struct {
				Clear *struct{} `xml:"clear"`
				Add   []struct {
					Value string `xml:"value,attr"`
				} `xml:"add"`
			} `xml:"packageSources"`
			Mapping *struct{} `xml:"packageSourceMapping"`
		}
		if xml.Unmarshal(data, &config) != nil || config.Mapping != nil {
			return true
		}
		if config.Sources.Clear != nil && len(config.Sources.Add) == 0 {
			return true
		}
		for _, src := range config.Sources.Add {
			if !common.DefaultNuGetFeed(src.Value) {
				return true
			}
		}
		return false
	}
	const npm = "https://registry.npmjs.org"
	if name == ".yarnrc.yml" {
		var yarn struct {
			Registry *string `yaml:"npmRegistryServer"`
		}
		return yaml.Unmarshal(data, &yarn) != nil || yarn.Registry != nil && strings.TrimSuffix(*yarn.Registry, "/") != npm
	}
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "registry") {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		if strings.TrimSuffix(value, "/") != npm {
			return true
		}
	}
	return false
}
