package runtimeversion

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tailscale/hujson"
	"gopkg.in/yaml.v3"
)

func devcontainer(data []byte, add addRuntime) error {
	data, err := hujson.Standardize(data)
	if err != nil {
		return err
	}
	var config struct{ Features map[string]json.RawMessage }
	if err = json.Unmarshal(data, &config); err != nil {
		return err
	}
	// The tag on an OCI feature identifies the installer. Only the version
	// option of a known feature describes the tool that it will install.
	for _, key := range slices.Sorted(maps.Keys(config.Features)) {
		path, ok := strings.CutPrefix(key, "ghcr.io/devcontainers/features/")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(path, "@")
		name, _, _ = strings.Cut(name, ":")
		switch name {
		case "node", "go", "java", "python", "ruby", "rust", "dotnet", "php":
		default:
			continue
		}
		var options struct{ Version string }
		if err := json.Unmarshal(config.Features[key], &options); err != nil {
			continue
		}
		token := strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
		if err := add.literal(toolRuntimes[name], options.Version, "selection", "/features/"+token+"/version", "devcontainer"); err != nil {
			return err
		}
	}
	return nil
}

func travis(data []byte, add addRuntime) error {
	var config yaml.Node
	if err := yaml.Unmarshal(data, &config); err != nil {
		return err
	}
	if len(config.Content) != 1 || config.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	settings := config.Content[0].Content
	for i := 0; i+1 < len(settings); i += 2 {
		key, value := settings[i].Value, settings[i+1]
		name := map[string]string{"node_js": "node", "python": "python", "go": "go", "rvm": "ruby", "jdk": "java", "rust": "rust", "elixir": "elixir", "otp_release": "erlang", "dart": "dart", "scala": "scala", "php": "php", "julia": "julia", "perl": "perl", "ghc": "haskell", "r": "r"}[key]
		if name == "" {
			continue
		}
		values := []*yaml.Node{value}
		if value.Kind == yaml.SequenceNode {
			values = value.Content
		}
		for index, item := range values {
			if item.Kind != yaml.ScalarNode || item.Tag != "!!str" && item.Tag != "!!int" && item.Tag != "!!float" {
				continue
			}
			pointer := key
			if value.Kind == yaml.SequenceNode {
				pointer += fmt.Sprintf("[%d]", index)
			}
			if err := add.literal(name, item.Value, "selection", pointer, "ci=travis"); err != nil {
				return err
			}
		}
	}
	return nil
}
