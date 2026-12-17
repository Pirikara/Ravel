package runtimeversion

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/pelletier/go-toml/v2"
)

type miseConfig struct {
	Settings  map[string]any    `toml:"settings"`
	Tools     map[string]any    `toml:"tools"`
	ToolAlias map[string]any    `toml:"tool_alias"`
	Alias     map[string]any    `toml:"alias"`
	Plugins   map[string]string `toml:"plugins"`
}

func (c miseConfig) toolName(tool string) (string, bool) {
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
		return tool, true
	}
	return strings.TrimPrefix(tool, "core:"), false
}

func parseMiseTools(data []byte, add addSourced) error {
	var config miseConfig
	if err := toml.Unmarshal(data, &config); err != nil {
		return err
	}
	for _, tool := range slices.Sorted(maps.Keys(config.Tools)) {
		name, custom := config.toolName(tool)
		if !common.PlainToolName(tool) && !miseToolName.MatchString(tool) {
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
			info := toolInfo{backend: name, pointer: "tools." + tool, generic: custom}
			if custom {
				info.plugin(config.Plugins[name], "plugins."+name)
			}
			backend, _, _ := strings.Cut(info.backend, ":")
			if settings, ok := config.Settings[backend].(map[string]any); ok {
				info.options(settings, "settings."+backend)
			}
			if options, ok := entry.(map[string]any); ok {
				info.options(options, pointer)
			}
			if err := add(name, version, "selection", pointer+field, policy, info); err != nil {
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

func miseLockedTools(data []byte, add addSourced) error {
	var lock struct{ Tools map[string][]map[string]any }
	if err := toml.Unmarshal(data, &lock); err != nil {
		return err
	}
	for _, tool := range slices.Sorted(maps.Keys(lock.Tools)) {
		if !common.PlainToolName(tool) && !miseToolName.MatchString(tool) {
			continue
		}
		for i, entry := range lock.Tools[tool] {
			version, _ := entry["version"].(string)
			if !staticSelector(version) {
				continue
			}
			key := fmt.Sprintf("tools.%s[%d]", tool, i)
			backend, _ := entry["backend"].(string)
			pointer := key + ".backend"
			if backend == "" {
				backend = tool
				pointer = key
			}
			info := toolInfo{backend: backend, pointer: pointer}
			if options, ok := entry["options"].(map[string]any); ok {
				info.options(options, key+".options")
			}
			info.lockSources(key, entry)
			if err := add(strings.TrimPrefix(backend, "core:"), version, "resolved", key+".version", "", info); err != nil {
				return err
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
