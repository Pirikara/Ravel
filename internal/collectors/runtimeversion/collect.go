package runtimeversion

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"
)

const maxSourceBytes = 2 << 20

var swiftToolsVersion = regexp.MustCompile(`^//\s*swift-tools-version:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*$`)

var toolRuntimes = map[string]string{
	"node": "node", "nodejs": "node", "go": "go", "golang": "go", "python": "python", "ruby": "ruby",
	"rust": "rust", "java": "java", "deno": "deno", "bun": "bun", "dotnet": "dotnet-sdk", "flutter": "flutter",
	"dart": "dart", "elixir": "elixir", "erlang": "erlang", "php": "php", "julia": "julia", "crystal": "crystal",
	"scala": "scala", "kotlin": "kotlin", "lua": "lua", "perl": "perl", "R": "r", "r": "r", "ghc": "haskell",
	"swift": "swift", "zig": "zig", "ocaml": "ocaml", "gleam": "gleam", "elm": "elm", "clojure": "clojure", "graalvm": "graalvm", "groovy": "groovy", "jruby": "jruby", "raku": "raku", "nim": "nim", "racket": "racket", "terraform": "terraform", "opentofu": "opentofu",
}

type Result struct {
	Requirements []model.VersionRequirement
	Tools        []model.VersionRequirement
	Sources      []string
	Issues       []model.Issue
}

func (r Result) HasDeclarations() bool {
	return len(r.Requirements)+len(r.Tools) > 0
}

// CollectDirectory reads only well-known declarations at this directory's
// root. It never invokes a runtime or treats a declaration as an installed one.
func CollectDirectory(directory string) Result {
	result := Result{}
	files, err := projectFiles(directory)
	if err != nil {
		result.Issues = append(result.Issues, model.Issue{Code: "runtime_declaration_invalid", Scope: directory})
	}
	rustLegacy := slices.Contains(files, "rust-toolchain")
	for _, name := range files {
		if name == "rust-toolchain.toml" && rustLegacy {
			continue
		}
		result.collectFile(directory, name)
	}
	return result
}

// CollectFile scans a recognized runtime configuration without including its siblings.
func CollectFile(scope, file string) Result {
	var result Result
	name, err := filepath.Rel(scope, file)
	if err == nil {
		result.collectFile(scope, filepath.ToSlash(name))
	}
	return result
}

func (result *Result) collectFile(directory, name string) {
	file := filepath.Join(directory, name)
	data, exists, err := readSource(file)
	if !exists {
		return
	}
	var declarations *Result
	if err == nil {
		declarations, err = parse(name, file, directory, data)
	}
	if err != nil {
		result.Sources = append(result.Sources, file)
		result.Issues = append(result.Issues, model.Issue{Code: "runtime_declaration_invalid", Name: name, Scope: file})
		return
	}
	result.Issues = append(result.Issues, declarations.Issues...)
	if declarations.HasDeclarations() || len(declarations.Issues) != 0 {
		result.Sources = append(result.Sources, file)
		result.Requirements = append(result.Requirements, declarations.Requirements...)
		result.Tools = append(result.Tools, declarations.Tools...)
	}
}

func readSource(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSourceBytes {
		return nil, true, errors.New("runtime declaration must be a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, true, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSourceBytes+1))
	if err != nil || len(data) > maxSourceBytes {
		return nil, true, errors.New("runtime declaration exceeds read limit")
	}
	return data, true, nil
}

func parse(name, file, scope string, data []byte) (*Result, error) {
	out := &Result{}
	kind := fileKind(name)
	profile := miseProfile(name)
	if kind == "python-script" {
		scope = file
	}
	var source common.EvidenceSource
	record := func(dst *[]model.VersionRequirement, runtime, requirement, relation, pointer, policy string, info toolInfo) error {
		if profile != "" {
			if policy != "" {
				policy += " "
			}
			policy += "config=" + profile
		}
		requirement = strings.TrimSpace(requirement)
		if requirement == "" || requirement == "*" || requirement == "system" {
			return nil
		}
		if (len(requirement) > 128 && info.directURL == "") || len(requirement) > 2048 || strings.ContainsAny(requirement, "\x00\r\n\t") || len(policy) > 128 || strings.ContainsAny(policy, "\x00\r\n\t") {
			return errors.New("invalid runtime version requirement")
		}
		if !out.HasDeclarations() {
			source = common.NewEvidenceSource(file, "repository-runtime", data)
		}
		evidence := source.At(pointer)
		evidence.Method = "repository-declaration"
		if line, err := strconv.Atoi(strings.TrimPrefix(pointer, "line:")); strings.HasPrefix(pointer, "line:") && err == nil {
			evidence.Line = line
		}
		item := model.VersionRequirement{Name: runtime, Requirement: requirement, Relation: relation, Scope: scope, Policy: policy, Evidence: evidence}
		info.apply(&item)
		*dst = append(*dst, item)
		return nil
	}
	add := func(name, version, relation, pointer, policy string) error {
		return record(&out.Requirements, name, version, relation, pointer, policy, toolInfo{})
	}
	// Keep source metadata on the emitting record even when several entries
	// share their name and version. A plugin can shadow a built-in runtime.
	sourced := func(name, version, relation, pointer, policy string, info toolInfo) error {
		if runtime := toolRuntimes[name]; runtime != "" && !info.generic {
			return record(&out.Requirements, runtime, version, relation, pointer, policy, info)
		}
		version = strings.TrimSpace(version)
		if info.directURL != "" {
			if !common.PlainToolName(name) {
				return nil
			}
			version = info.directURL
		} else if !literalTool(name, version, kind) {
			return nil
		}
		return record(&out.Tools, name, version, relation, pointer, policy, info)
	}
	tool := func(name, version, relation, pointer, policy string) error {
		return sourced(name, version, relation, pointer, policy, toolInfo{generic: true})
	}
	managed := func(name, version, relation, pointer, policy string) error {
		return sourced(name, version, relation, pointer, policy, toolInfo{})
	}
	switch kind {
	case "hermit":
		match := hermitVersionPin.FindStringSubmatch(filepath.Base(file))
		channel := match == nil
		if channel {
			match = hermitChannelPin.FindStringSubmatch(filepath.Base(file))
		}
		if match == nil {
			break
		}
		name := match[1]
		if name == "python3" {
			name = "python"
		}
		// A hyphen before a channel can also be part of the tool name.
		if channel && toolRuntimes[name] == "" && !strings.Contains(match[0], "@") {
			break
		}
		if err := managed(name, match[2], "selection", "filename", "hermit"); err != nil {
			return nil, err
		}
	case "version-file":
		runtime := singleVersion[name]
		lines := versionLines(data)
		if len(lines) == 0 {
			return nil, errors.New("empty version file")
		}
		if name != ".python-version" {
			lines = lines[:1]
		}
		for _, line := range lines {
			if !staticSelector(line.value) {
				continue
			}
			if err := add(runtime, line.value, "selection", fmt.Sprintf("line:%d", line.number), ""); err != nil {
				return nil, err
			}
		}
	case ".tool-versions":
		for _, line := range versionLines(data) {
			fields := strings.Fields(line.value)
			if len(fields) < 2 || fields[1] == "=" {
				continue
			}
			for _, value := range fields[1:] {
				if !staticSelector(value) {
					continue
				}
				if err := managed(fields[0], value, "selection", fmt.Sprintf("line:%d", line.number), ""); err != nil {
					return nil, err
				}
			}
		}
	case "mise.toml", ".mise.toml":
		if err := parseMiseTools(data, sourced); err != nil {
			return nil, err
		}
	case "mise.lock":
		if err := miseLockedTools(data, sourced); err != nil {
			return nil, err
		}
	case ".prototools":
		if err := parseProtoTools(data, sourced); err != nil {
			return nil, err
		}
	case ".sdkmanrc":
		if err := parseLines(kind, data, managed); err != nil {
			return nil, err
		}
	case "devbox.json":
		if err := parseDevbox(data, managed); err != nil {
			return nil, err
		}
	case "devbox.lock":
		if err := devboxLock(data, sourced); err != nil {
			return nil, err
		}
	case "package.json":
		invalid := func(pointer string) {
			out.Issues = append(out.Issues, model.Issue{Code: "runtime_declaration_invalid", Name: pointer, Scope: file})
		}
		if err := packageJSON(data, add, tool, sourced, invalid); err != nil {
			return nil, err
		}
	case "pyproject.toml":
		var manifest struct {
			Project struct {
				RequiresPython string `toml:"requires-python"`
			} `toml:"project"`
			Tool struct {
				Poetry struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"poetry"`
			} `toml:"tool"`
		}
		if err := toml.Unmarshal(data, &manifest); err != nil {
			return nil, err
		}
		if err := add("python", manifest.Project.RequiresPython, "compatibility", "project.requires-python", ""); err != nil {
			return nil, err
		}
		if value, ok := manifest.Tool.Poetry.Dependencies["python"].(string); ok {
			if err := add("python", value, "compatibility", "tool.poetry.dependencies.python", ""); err != nil {
				return nil, err
			}
		} else if value, ok := manifest.Tool.Poetry.Dependencies["python"].(map[string]any); ok {
			if version, ok := value["version"].(string); ok {
				if err := add("python", version, "compatibility", "tool.poetry.dependencies.python.version", ""); err != nil {
					return nil, err
				}
			}
		}
	case "go.mod", "go.work":
		if name == "go.mod" {
			mod, err := modfile.Parse(file, data, nil)
			if err != nil {
				return nil, err
			}
			if mod.Go != nil {
				if err := add("go", mod.Go.Version, "minimum", "go", ""); err != nil {
					return nil, err
				}
			}
			if mod.Toolchain != nil {
				if err := add("go", strings.TrimPrefix(mod.Toolchain.Name, "go"), "suggested", "toolchain", ""); err != nil {
					return nil, err
				}
			}
		} else {
			work, err := modfile.ParseWork(file, data, nil)
			if err != nil {
				return nil, err
			}
			if work.Go != nil {
				if err := add("go", work.Go.Version, "minimum", "go", ""); err != nil {
					return nil, err
				}
			}
			if work.Toolchain != nil {
				if err := add("go", strings.TrimPrefix(work.Toolchain.Name, "go"), "suggested", "toolchain", ""); err != nil {
					return nil, err
				}
			}
		}
	case "Cargo.toml":
		var manifest struct {
			Package struct {
				RustVersion any `toml:"rust-version"`
			} `toml:"package"`
			Workspace struct {
				Package struct {
					RustVersion string `toml:"rust-version"`
				} `toml:"package"`
			} `toml:"workspace"`
		}
		if err := toml.Unmarshal(data, &manifest); err != nil {
			return nil, err
		}
		if value, ok := manifest.Package.RustVersion.(string); ok {
			if err := add("rust", value, "minimum", "package.rust-version", ""); err != nil {
				return nil, err
			}
		}
		if err := add("rust", manifest.Workspace.Package.RustVersion, "minimum", "workspace.package.rust-version", ""); err != nil {
			return nil, err
		}
	case "rust-toolchain", "rust-toolchain.toml":
		channel := ""
		pointer := "toolchain.channel"
		if name == "rust-toolchain" && !bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
			lines := versionLines(data)
			if len(lines) > 0 {
				channel = lines[0].value
				pointer = fmt.Sprintf("line:%d", lines[0].number)
			}
		} else {
			var manifest struct {
				Toolchain struct {
					Channel string `toml:"channel"`
				} `toml:"toolchain"`
			}
			if err := toml.Unmarshal(data, &manifest); err != nil {
				return nil, err
			}
			channel = manifest.Toolchain.Channel
		}
		if err := add("rust", channel, "selection", pointer, ""); err != nil {
			return nil, err
		}
	case "global.json":
		var manifest struct {
			SDK struct {
				Version     string `json:"version"`
				RollForward string `json:"rollForward"`
			} `json:"sdk"`
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, err
		}
		if err := add("dotnet-sdk", manifest.SDK.Version, "selection", "/sdk/version", manifest.SDK.RollForward); err != nil {
			return nil, err
		}
	case "Package.swift":
		line, _, _ := bytes.Cut(data, []byte("\n"))
		match := swiftToolsVersion.FindSubmatch(bytes.TrimSuffix(line, []byte("\r")))
		if match != nil {
			if err := add("swift-tools", string(match[1]), "minimum", "line:1", ""); err != nil {
				return nil, err
			}
		}
	case "pubspec.yaml":
		var manifest struct {
			Environment struct {
				SDK     string `yaml:"sdk"`
				Flutter string `yaml:"flutter"`
			} `yaml:"environment"`
		}
		if err := yaml.Unmarshal(data, &manifest); err != nil {
			return nil, err
		}
		if err := add("dart", manifest.Environment.SDK, "compatibility", "environment.sdk", ""); err != nil {
			return nil, err
		}
		if err := add("flutter", manifest.Environment.Flutter, "compatibility", "environment.flutter", ""); err != nil {
			return nil, err
		}
	default:
		if err := parseProjectConfig(kind, data, add); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type versionLine struct {
	value  string
	number int
}

func versionLines(data []byte) []versionLine {
	var lines []versionLine
	for index, line := range strings.Split(string(data), "\n") {
		value, _, _ := strings.Cut(line, "#")
		value = strings.TrimSpace(value)
		if value != "" {
			lines = append(lines, versionLine{value: value, number: index + 1})
		}
	}
	return lines
}
