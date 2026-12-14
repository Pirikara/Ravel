package runtimeversion

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

type miseConfig struct {
	Tools     map[string]any    `toml:"tools"`
	ToolAlias map[string]any    `toml:"tool_alias"`
	Alias     map[string]any    `toml:"alias"`
	Plugins   map[string]string `toml:"plugins"`
}

func (c miseConfig) runtime(tool string) string {
	// mise looks up backend overrides under the canonical short name.
	tool = strings.TrimPrefix(tool, "core:")
	switch tool {
	case "nodejs":
		tool = "node"
	case "golang":
		tool = "go"
	case "dotnet-core":
		tool = "dotnet"
	}
	alias, ok := c.ToolAlias[tool]
	if !ok {
		alias = c.Alias[tool]
	}
	switch a := alias.(type) {
	case string:
		tool = a
	case map[string]any:
		if backend, ok := a["backend"].(string); ok {
			tool = backend
		}
	}
	if _, custom := c.Plugins[tool]; custom {
		return ""
	}
	return toolRuntimes[strings.TrimPrefix(tool, "core:")]
}

func parseMiseTools(data []byte, add func(runtime, requirement, relation, pointer, policy string) error) error {
	var config miseConfig
	if err := toml.Unmarshal(data, &config); err != nil {
		return err
	}
	for _, tool := range slices.Sorted(maps.Keys(config.Tools)) {
		runtime := config.runtime(tool)
		if runtime == "" {
			continue
		}
		entry := config.Tools[tool]
		values, list := entry.([]any)
		if !list {
			values = []any{entry}
		}
		for i, entry := range values {
			pointer := "tools." + tool
			if list {
				pointer += fmt.Sprintf("[%d]", i)
			}
			version, field, policy := miseVersion(entry)
			if version == "" {
				continue
			}
			if err := add(runtime, version, "selection", pointer+field, policy); err != nil {
				return err
			}
		}
	}
	return nil
}

func miseVersion(entry any) (version, field, policy string) {
	version, _ = entry.(string)
	if options, ok := entry.(map[string]any); ok {
		version, _ = options["version"].(string)
		field = ".version"
		if prefix, ok := options["prefix"].(string); ok && prefix != "" {
			version, field = "prefix:"+prefix, ".prefix"
		}
		if os, exists := options["os"]; exists {
			policy = miseOSPolicy(os)
			if policy == "" {
				return "", "", ""
			}
		}
	}
	version = strings.TrimSpace(version)
	// Only record version requests. A path, a source reference, or a template
	// would need more evidence before it could identify a runtime release.
	if kind, _, qualified := strings.Cut(version, ":"); qualified && kind != "prefix" {
		return "", "", ""
	}
	if strings.ContainsAny(version, "{}$") {
		return "", "", ""
	}
	return version, field, policy
}

var miseOSFilter = regexp.MustCompile(`^[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)?$`)

func miseOSPolicy(value any) string {
	filters, list := value.([]any)
	if !list {
		filters = []any{value}
	}
	var names []string
	for _, filter := range filters {
		name, ok := filter.(string)
		if !ok || !miseOSFilter.MatchString(name) {
			return ""
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return ""
	}
	return "os=" + strings.Join(names, ",")
}

func miseLockedTools(data []byte, add addRuntime) error {
	var lock struct {
		Tools map[string][]struct {
			Version string
			Backend string
		}
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return err
	}
	for _, tool := range slices.Sorted(maps.Keys(lock.Tools)) {
		for i, entry := range lock.Tools[tool] {
			identity := tool
			if entry.Backend != "" {
				var core bool
				identity, core = strings.CutPrefix(entry.Backend, "core:")
				if !core {
					continue
				}
			}
			if runtime := toolRuntimes[identity]; runtime != "" {
				if err := add.literal(runtime, entry.Version, "resolved", fmt.Sprintf("tools.%s[%d].version", tool, i), ""); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func miseProfile(name string) string {
	kind := fileKind(name)
	if kind != "mise.toml" && kind != "mise.lock" || strings.HasPrefix(name, ".config/mise/conf.d/") {
		return ""
	}
	base := path.Base(name)
	stem := strings.TrimPrefix(strings.TrimSuffix(base, path.Ext(base)), ".")
	_, profile, _ := strings.Cut(stem, ".")
	return profile
}
