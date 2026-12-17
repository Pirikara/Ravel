package runtimeversion

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
	"gopkg.in/yaml.v3"
)

type addRuntime func(runtime, version, relation, pointer, policy string) error

// Keep literal selectors and ranges. Expressions, indirections and paths
// require additional evidence before they can be reported as version requests.
func staticSelector(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && value != "system" && !strings.ContainsAny(value, "$`{}:\\") &&
		(!strings.Contains(value, "/") || strings.HasPrefix(value, "lts/")) && !strings.HasPrefix(value, ".")
}

func (add addRuntime) literal(runtime, value, relation, pointer, policy string) error {
	if !staticSelector(value) {
		return nil
	}
	return add(runtime, value, relation, pointer, policy)
}

// JSON and TOML paths below address documented project fields only. Fields of
// a package dependency or a build task do not describe the enclosing project.
type configField struct{ name, key, relation, policy string }

func extractFields(data []byte, format string, add addRuntime, fields ...configField) error {
	var doc map[string]any
	switch format {
	case "json":
		if err := json.Unmarshal(data, &doc); err != nil {
			return err
		}
	case "toml":
		if err := toml.Unmarshal(data, &doc); err != nil {
			return err
		}
	case "yaml":
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return err
		}
	}
	for _, field := range fields {
		var value any = doc
		for _, key := range strings.Split(field.key, ".") {
			table, _ := value.(map[string]any)
			value = table[key]
		}
		s, _ := value.(string)
		pointer := field.key
		if format == "json" {
			pointer = "/" + strings.ReplaceAll(pointer, ".", "/")
		}
		if err := add.literal(field.name, s, field.relation, pointer, field.policy); err != nil {
			return err
		}
	}
	return nil
}

func parseProjectConfig(kind string, data []byte, add addRuntime) error {
	switch kind {
	case "travis":
		return travis(data, add)
	case "devcontainer":
		return devcontainer(data, add)
	case "python-script":
		return parseScriptBlock(data, add)
	case "dotnet-runtimeconfig":
		return parseDotnetRuntime(data, add)
	case "stack.yaml":
		var config map[string]any
		if err := yaml.Unmarshal(data, &config); err != nil {
			return err
		}
		for _, key := range []string{"compiler", "snapshot", "resolver"} {
			value, exists := config[key]
			if !exists {
				continue
			}
			literal, _ := value.(string)
			if version, ok := strings.CutPrefix(literal, "ghc-"); ok && numericVersion.MatchString(version) {
				return add("haskell", version, "selection", key, "stack")
			}
			// A custom compiler or snapshot has no static GHC release here.
			break
		}
		return nil
	case ".fvmrc":
		var config struct {
			Flutter, FlutterSDKVersion string
			Flavors                    map[string]string
		}
		if err := json.Unmarshal(data, &config); err != nil {
			return err
		}
		value, pointer := config.Flutter, "/flutter"
		if value == "" {
			value, pointer = config.FlutterSDKVersion, "/flutterSdkVersion"
		}
		if err := add.literal("flutter", value, "selection", pointer, ""); err != nil {
			return err
		}
		for _, flavor := range slices.Sorted(maps.Keys(config.Flavors)) {
			token := strings.NewReplacer("~", "~0", "/", "~1").Replace(flavor)
			if err := add.literal("flutter", config.Flavors[flavor], "selection", "/flavors/"+token, "flavor="+flavor); err != nil {
				return err
			}
		}
	case "Pipfile":
		return extractFields(data, "toml", add, configField{"python", "requires.python_version", "selection", ""}, configField{"python", "requires.python_full_version", "selection", ""})
	case "composer.json":
		return extractFields(data, "json", add, configField{"php", "require.php", "compatibility", ""}, configField{"php", "require-dev.php", "compatibility", "group=dev"}, configField{"php", "config.platform.php", "selection", "simulated-platform"})
	case "Project.toml":
		return extractFields(data, "toml", add, configField{"julia", "compat.julia", "compatibility", ""})
	case "elm.json":
		return extractFields(data, "json", add, configField{"elm", "elm-version", "compatibility", ""})
	case "gleam.toml":
		return extractFields(data, "toml", add, configField{"gleam", "gleam", "compatibility", ""})
	case "shard.yml":
		return extractFields(data, "yaml", add, configField{"crystal", "crystal", "compatibility", ""})
	case "pnpm-workspace.yaml":
		return extractFields(data, "yaml", add, configField{"node", "useNodeVersion", "selection", ""}, configField{"node", "nodeVersion", "compatibility", "engine-check"})
	case "setup.cfg":
		return setupPythonRequirement(data, add)
	case "gradle-jvm", ".npmrc", "unity-version", "runtime.txt", "meteor-release", "Gemfile":
		return parseLines(kind, data, add)
	}
	return nil
}

func parseProtoTools(data []byte, add addSourced) error {
	var entries map[string]any
	if err := toml.Unmarshal(data, &entries); err != nil {
		return err
	}
	custom, _ := entries["plugins"].(map[string]any)
	toolPlugins, _ := custom["tools"].(map[string]any)
	for _, tool := range slices.Sorted(maps.Keys(entries)) {
		value, ok := entries[tool].(string)
		if !ok {
			continue
		}
		if !staticSelector(value) {
			continue
		}
		info := toolInfo{}
		if raw, ok := toolPlugins[tool]; ok {
			info.plugin(raw, "plugins.tools."+tool)
		} else if raw, ok := custom[tool]; ok {
			info.plugin(raw, "plugins."+tool)
		}
		if err := add(tool, value, "selection", tool, "", info); err != nil {
			return err
		}
	}
	return nil
}

var corepackHash = regexp.MustCompile(`\+sha(?:224\.[a-fA-F0-9]{56}|256\.[a-fA-F0-9]{64}|384\.[a-fA-F0-9]{96}|512\.[a-fA-F0-9]{128})$`)

// Keep a qualified mise backend as written. Its short name may collide with a runtime.
var miseToolName = regexp.MustCompile(`^[a-zA-Z0-9_-]+:@?[a-zA-Z0-9][a-zA-Z0-9_.+-]*(/[a-zA-Z0-9][a-zA-Z0-9_.+-]*)*$`)

func literalTool(name, value, kind string) bool {
	if len(name) > 128 || len(value) > 128 {
		return false
	}
	mise := kind == "mise.toml" || kind == ".mise.toml" || kind == "mise.lock"
	if !common.PlainToolName(name) && !(mise && miseToolName.MatchString(name)) {
		return false
	}
	if mise {
		value = strings.TrimPrefix(value, "prefix:")
	}
	return common.LiteralToolSelector(value)
}

func packageJSON(data []byte, add, tool addRuntime, sourced addSourced, invalid func(string)) error {
	var doc struct {
		Engines        map[string]any
		Volta          map[string]any
		PackageManager any
		DevEngines     struct{ Runtime, PackageManager json.RawMessage }
		Pnpm           struct{ ExecutionEnv struct{ NodeVersion string } }
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(doc.Engines)) {
		value, _ := doc.Engines[name].(string)
		emit := tool
		if common.IsJSRuntime(name) {
			emit = add
		}
		if err := emit.literal(name, value, "compatibility", "/engines/"+name, ""); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(doc.Volta)) {
		if name == "extends" {
			continue
		}
		value, _ := doc.Volta[name].(string)
		emit := tool
		if common.IsJSRuntime(name) {
			emit = add
		}
		if err := emit.literal(name, value, "selection", "/volta/"+name, ""); err != nil {
			return err
		}
	}
	if spec, ok := doc.PackageManager.(string); ok {
		if name, version, found := strings.Cut(spec, "@"); found {
			v := corepackHash.ReplaceAllString(version, "")
			info := corepackSource(name, v)
			info.integrity = strings.TrimPrefix(version[len(v):], "+")
			if err := sourced(name, v, "selection", "/packageManager", "", info); err != nil {
				return err
			}
		}
	}
	if err := add.literal("node", doc.Pnpm.ExecutionEnv.NodeVersion, "selection", "/pnpm/executionEnv/nodeVersion", ""); err != nil {
		return err
	}
	for _, field := range []struct {
		name string
		raw  json.RawMessage
	}{{"runtime", doc.DevEngines.Runtime}, {"packageManager", doc.DevEngines.PackageManager}} {
		requests, list, err := common.JSRuntimeRequests(field.raw)
		if err != nil {
			invalid("/devEngines/" + field.name)
			continue
		}
		for i, request := range requests {
			emit := tool
			if field.name == "runtime" && common.IsJSRuntime(request.Name) {
				emit = add
			}
			pointer := "/devEngines/" + field.name
			if list {
				pointer += fmt.Sprintf("/%d", i)
			}
			if err := emit.literal(request.Name, request.Version, "compatibility", pointer+"/version", "development"); err != nil {
				return err
			}
		}
	}
	return nil
}

var numericVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*(?:[-+][a-zA-Z0-9._-]+)?$`)
var gemfileSource = regexp.MustCompile(`^source\s+["'][^"'\\]+["']$`)
var rubyString = regexp.MustCompile(`^('[^'\\#]*'|"[^"\\#]*")(.*)$`)
var pythonRuntime = regexp.MustCompile(`^python-([0-9]+\.[0-9]+\.[0-9]+)$`)

func parseLines(kind string, data []byte, add addRuntime) error {
	for _, line := range versionLines(data) {
		pointer := fmt.Sprintf("line:%d", line.number)
		name, value, relation, policy := "", "", "selection", ""
		key, v, _ := strings.Cut(line.value, "=")
		key, v = strings.TrimSpace(key), strings.TrimSpace(v)
		switch kind {
		case ".sdkmanrc":
			name, value = key, v
		case "gradle-jvm":
			if key == "toolchainVersion" {
				name, value, policy = "java", v, "gradle-daemon"
			}
		case ".npmrc":
			v = npmVersionValue(v)
			switch key {
			case "use-node-version":
				name, value = "node", v
			case "node-version":
				name, value, relation, policy = "node", v, "compatibility", "engine-check"
			}
		case "unity-version":
			if s, ok := strings.CutPrefix(line.value, "m_EditorVersion: "); ok {
				name, value = "unity", s
			}
		case "meteor-release":
			if s, ok := strings.CutPrefix(line.value, "METEOR@"); ok {
				name, value = "meteor", s
			}
		case "runtime.txt":
			if m := pythonRuntime.FindStringSubmatch(line.value); m != nil {
				name, value = "python", m[1]
			}
		case "Gemfile":
			if strings.HasPrefix(line.value, "ruby ") || strings.HasPrefix(line.value, "ruby(") || strings.HasPrefix(line.value, "ruby\t") {
				return gemfileRuby(strings.TrimSpace(line.value[4:]), pointer, add)
			}
			// A literal at the start of the DSL is unambiguous. Later lines may be
			// inside conditional Ruby, a multiline string or a heredoc.
			if !gemfileSource.MatchString(line.value) {
				return nil
			}
		}
		if name != "" {
			if err := add.literal(name, value, relation, pointer, policy); err != nil {
				return err
			}
		}
	}
	return nil
}

func npmVersionValue(value string) string {
	if strings.HasPrefix(value, `"`) {
		var decoded string
		if json.Unmarshal([]byte(value), &decoded) != nil {
			return ""
		}
		return decoded
	}
	if strings.HasPrefix(value, "'") {
		if len(value) < 2 || value[len(value)-1] != '\'' {
			return ""
		}
		return value[1 : len(value)-1]
	}
	value, _, _ = strings.Cut(value, ";")
	return strings.TrimSpace(value)
}

func setupPythonRequirement(data []byte, add addRuntime) error {
	lines := strings.Split(string(data), "\n")
	inOptions := false
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			inOptions = line == "[options]"
			continue
		}
		sep := strings.IndexAny(line, "=:")
		if !inOptions || sep < 0 || !strings.EqualFold(strings.TrimSpace(line[:sep]), "python_requires") {
			continue
		}
		parts := []string{strings.TrimSpace(line[sep+1:])}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		for _, next := range lines[i+1:] {
			text := strings.TrimSpace(next)
			if text == "" || strings.HasPrefix(text, "#") || strings.HasPrefix(text, ";") {
				continue
			}
			if len(next)-len(strings.TrimLeft(next, " \t")) <= indent {
				break
			}
			parts = append(parts, text)
		}
		value := strings.TrimSpace(strings.Join(parts, " "))
		if strings.ContainsAny(value, "%#;") {
			return nil
		}
		return add.literal("python", value, "compatibility", fmt.Sprintf("line:%d", i+1), "")
	}
	return nil
}

// Recognize a literal Ruby version followed by Bundler's literal engine options.
func gemfileRuby(args, pointer string, add addRuntime) error {
	if strings.HasPrefix(args, "(") {
		if !strings.HasSuffix(args, ")") {
			return nil
		}
		args = strings.TrimSpace(args[1 : len(args)-1])
	}
	first := rubyString.FindStringSubmatch(args)
	if first == nil {
		return nil
	}
	version := first[1][1 : len(first[1])-1]
	options := map[string]string{}
	for rest := strings.TrimSpace(first[2]); rest != ""; {
		next, ok := strings.CutPrefix(rest, ",")
		key, raw, colon := strings.Cut(next, ":")
		key = strings.TrimSpace(key)
		if !ok || !colon || (key != "engine" && key != "engine_version") {
			return nil
		}
		option := rubyString.FindStringSubmatch(strings.TrimSpace(raw))
		if option == nil {
			return nil
		}
		options[key] = option[1][1 : len(option[1])-1]
		rest = strings.TrimSpace(option[2])
	}
	if err := add.literal("ruby", version, "compatibility", pointer, ""); err != nil {
		return err
	}
	switch engine := options["engine"]; engine {
	case "jruby", "truffleruby", "rbx":
		return add.literal(engine, options["engine_version"], "compatibility", pointer, "ruby-engine")
	}
	return nil
}

var hermitVersionPin = regexp.MustCompile(`^\.([a-zA-Z0-9_-]+?)(?:-|@)([0-9][a-zA-Z0-9._+-]*)\.pkg$`)
var hermitChannelPin = regexp.MustCompile(`^\.([a-zA-Z0-9_-]+?)(?:-|@)([a-zA-Z][a-zA-Z0-9_-]*)\.pkg$`)

func parseDevbox(data []byte, add addRuntime) error {
	standard, err := hujson.Standardize(data)
	if err != nil {
		return err
	}
	var doc struct{ Packages any }
	if err := json.Unmarshal(standard, &doc); err != nil {
		return err
	}

	switch pkgs := doc.Packages.(type) {
	case []any:
		for i, p := range pkgs {
			spec, _ := p.(string)
			name, version, ok := strings.Cut(spec, "@")
			if runtime := devboxTool(name); ok && runtime != "" {
				if err := add.literal(runtime, version, "selection", fmt.Sprintf("/packages/%d", i), "devbox"); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(pkgs)) {
			runtime := devboxTool(name)
			if runtime == "" {
				continue
			}
			pointer := "/packages/" + name
			version, _ := pkgs[name].(string)
			policy := "devbox"
			if conf, ok := pkgs[name].(map[string]any); ok {
				version, _ = conf["version"].(string)
				pointer += "/version"
				for _, field := range []string{"platforms", "excluded_platforms"} {
					if filters, exists := conf[field]; exists {
						os := miseOSPolicy(filters)
						if os == "" {
							version = ""
							break
						}
						policy += " " + field + "=" + strings.TrimPrefix(os, "os=")
					}
				}
			}
			if err := add.literal(runtime, version, "selection", pointer, policy); err != nil {
				return err
			}
		}
	}
	return nil
}

type dotnetFramework struct{ Name, Version string }

func parseDotnetRuntime(data []byte, add addRuntime) error {
	var config struct {
		RuntimeOptions struct {
			Framework                      dotnetFramework
			Frameworks, IncludedFrameworks []dotnetFramework
			RollForward                    string
		}
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return err
	}
	opts := config.RuntimeOptions
	record := func(f dotnetFramework, pointer, relation string) error {
		switch f.Name {
		case "Microsoft.NETCore.App", "Microsoft.AspNetCore.App", "Microsoft.WindowsDesktop.App":
		default:
			return nil
		}
		policy := f.Name
		if opts.RollForward != "" && relation != "recorded" {
			policy += " rollForward=" + opts.RollForward
		}
		return add.literal("dotnet", f.Version, relation, pointer+"/version", policy)
	}
	if err := record(opts.Framework, "/runtimeOptions/framework", "compatibility"); err != nil {
		return err
	}
	for i, f := range opts.Frameworks {
		if err := record(f, fmt.Sprintf("/runtimeOptions/frameworks/%d", i), "compatibility"); err != nil {
			return err
		}
	}
	for i, f := range opts.IncludedFrameworks {
		if err := record(f, fmt.Sprintf("/runtimeOptions/includedFrameworks/%d", i), "recorded"); err != nil {
			return err
		}
	}
	return nil
}

func devboxTool(name string) string {
	switch name {
	case "nodejs-slim":
		return "node"
	case "python3":
		return "python"
	case "jdk", "jdk_headless":
		return "java"
	}
	return name
}

func devboxLock(data []byte, add addSourced) error {
	var lock struct {
		Packages map[string]struct{ Source, Version, Resolved string }
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(lock.Packages)) {
		name, _, ok := strings.Cut(key, "@")
		p := lock.Packages[key]
		if !ok || p.Source != "devbox-search" {
			continue
		}
		if runtime := devboxTool(name); runtime != "" && staticSelector(p.Version) && common.PlainToolName(name) {
			pointer := "/packages/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
			info := toolInfo{}
			if parts := devboxFlake.FindStringSubmatch(p.Resolved); parts != nil {
				if clean := downloadURL("https://github.com/" + parts[1] + "/tree/" + parts[2]); clean != "" {
					info.sources = []model.ToolSource{{Kind: "packaging_repository", Status: "declared", SafeURL: clean, Pointer: pointer + "/resolved"}}
				}
			}
			if err := add(runtime, p.Version, "resolved", pointer+"/version", "devbox", info); err != nil {
				return err
			}
		}
	}
	return nil
}
