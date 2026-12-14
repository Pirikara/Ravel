package runtimeversion

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Version manager files whose contents select one tool. Keep package-manager and
// build-tool versions out of the language runtime inventory.
var singleVersion = map[string]string{
	".nvmrc": "node", ".node-version": "node", ".n-node-version": "node",
	".python-version": "python", ".ruby-version": "ruby", ".bun-version": "bun", ".deno-version": "deno",
	".go-version": "go", ".golang-version": "go", ".java-version": "java", ".jdk-version": "java",
	".php-version": "php", ".perl-version": "perl", ".lua-version": "lua", ".luaversion": "lua",
	".exenv-version": "elixir", ".nim-version": "nim", ".swift-version": "swift", ".kotlin-version": "kotlin", ".scala-version": "scala", ".crystal-version": "crystal",
	".elixir-version": "elixir", ".erlang-version": "erlang", ".julia-version": "julia", ".r-version": "r",
	".zig-version": "zig", ".haskell-version": "haskell", ".ocaml-version": "ocaml",
	".gleam-version": "gleam", ".terraform-version": "terraform", ".opentofu-version": "opentofu",
	".xcode-version": "xcode",
}

// Keys containing a slash are only recognized at the documented project location.
var declarations = map[string]string{
	".tool-versions": ".tool-versions", "rust-toolchain": "rust-toolchain", "rust-toolchain.toml": "rust-toolchain.toml",
	"package.json": "package.json", "pyproject.toml": "pyproject.toml", "go.mod": "go.mod", "go.work": "go.work",
	"Cargo.toml": "Cargo.toml", "global.json": "global.json", "Package.swift": "Package.swift", "pubspec.yaml": "pubspec.yaml",
	".sdkmanrc": ".sdkmanrc", ".prototools": ".prototools", "runtime.txt": "runtime.txt",
	".fvmrc": ".fvmrc", ".fvm/fvm_config.json": ".fvmrc", "Pipfile": "Pipfile", "composer.json": "composer.json",
	"Project.toml": "Project.toml", "JuliaProject.toml": "Project.toml", "elm.json": "elm.json", "gleam.toml": "gleam.toml",
	"shard.yml": "shard.yml", "shard.yaml": "shard.yml", "pnpm-workspace.yaml": "pnpm-workspace.yaml",
	".meteor/release": "meteor-release", "ProjectSettings/ProjectVersion.txt": "unity-version",
	"gradle/gradle-daemon-jvm.properties": "gradle-jvm", ".npmrc": ".npmrc", "setup.cfg": "setup.cfg",
	".travis.yml": "travis", ".devcontainer.json": "devcontainer", ".devcontainer/devcontainer.json": "devcontainer", "stack.yaml": "stack.yaml", "Gemfile": "Gemfile", "devbox.json": "devbox.json", "devbox.lock": "devbox.lock",
}

var configDirectories = map[string]bool{
	".config": true, ".config/mise": true, ".config/mise/conf.d": true, "mise": true, ".mise": true,
	".devcontainer": true, ".fvm": true, ".meteor": true, "ProjectSettings": true, "gradle": true,
}

func fileKind(relative string) string {
	if !strings.Contains(relative, "/") && strings.HasSuffix(relative, ".py") {
		return "python-script"
	}
	if !strings.Contains(relative, "/") && strings.HasSuffix(relative, ".runtimeconfig.json") {
		return "dotnet-runtimeconfig"
	}
	if singleVersion[relative] != "" {
		return "version-file"
	}
	if kind := declarations[relative]; kind != "" {
		return kind
	}
	dir, base := path.Split(relative)
	dir = strings.TrimSuffix(dir, "/")
	if base == "devcontainer.json" && strings.HasPrefix(dir, ".devcontainer/") && strings.Count(dir, "/") == 1 {
		return "devcontainer"
	}
	if dir == "bin" && strings.HasPrefix(base, ".") && strings.HasSuffix(base, ".pkg") {
		return "hermit"
	}
	if dir == ".config/mise/conf.d" && strings.HasSuffix(base, ".toml") {
		return "mise.toml"
	}
	var prefixes []string
	switch dir {
	case "":
		prefixes = []string{"mise", ".mise", ".rtx"}
	case ".config", ".config/mise":
		prefixes = []string{"mise"}
	case ".mise", "mise":
		prefixes = []string{"config"}
	default:
		return ""
	}
	if dir == ".config/mise" {
		prefixes = append(prefixes, "config")
	}
	for _, prefix := range prefixes {
		ext := filepath.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		if stem != prefix && !strings.HasPrefix(stem, prefix+".") {
			continue
		}
		if ext == ".toml" {
			return "mise.toml"
		}
		if ext == ".lock" && (prefix == "mise" || prefix == ".mise") {
			return "mise.lock"
		}
	}
	return ""
}

// ProjectDirectory maps a discovered file to its owning project without moving
// above the requested scan root or treating unrelated config.toml files as mise.
func ProjectDirectory(root, file string) (string, bool) {
	if root != "" {
		root = filepath.Clean(root)
	}
	dir := filepath.Dir(file)
	name := filepath.Base(file)
	if strings.HasSuffix(name, ".py") {
		return dir, hasScriptBlock(file)
	}
	if fileKind(name) == "" {
		switch name {
		case "devcontainer.json", "release", "gradle-daemon-jvm.properties", "fvm_config.json", "ProjectVersion.txt":
		default:
			if !strings.HasSuffix(name, ".toml") && !strings.HasSuffix(name, ".lock") && !strings.HasSuffix(name, ".pkg") {
				return "", false
			}
		}
	}
	var project string
	for candidate := dir; ; candidate = filepath.Dir(candidate) {
		rel, err := filepath.Rel(candidate, file)
		if err != nil {
			break
		}
		kind := fileKind(filepath.ToSlash(rel))
		if kind == "hermit" {
			if info, err := os.Lstat(filepath.Join(candidate, "bin", "hermit")); err != nil || !info.Mode().IsRegular() {
				kind = ""
			}
		}
		if kind != "" {
			project = candidate
		}
		if candidate == root || filepath.Dir(candidate) == candidate || strings.Count(filepath.ToSlash(rel), "/") >= 3 {
			break
		}
	}
	return project, project != ""
}

func projectFiles(directory string) ([]string, error) {
	var files []string
	var nestedErrors error
	var walk func(string) error
	walk = func(relative string) error {
		entries, err := os.ReadDir(filepath.Join(directory, relative))
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := filepath.ToSlash(filepath.Join(relative, entry.Name()))
			if entry.IsDir() {
				if name == "bin" {
					if info, err := os.Lstat(filepath.Join(directory, "bin", "hermit")); err == nil && info.Mode().IsRegular() {
						if err := walk(name); err != nil {
							nestedErrors = errors.Join(nestedErrors, err)
						}
					}
				} else if configDirectories[name] || relative == ".devcontainer" {
					if err := walk(name); err != nil {
						nestedErrors = errors.Join(nestedErrors, err)
					}
				}
			} else if kind := fileKind(name); kind != "" && (kind != "python-script" || hasScriptBlock(filepath.Join(directory, name))) {
				files = append(files, name)
			}
		}
		return nil
	}
	err := walk("")
	return files, errors.Join(err, nestedErrors)
}
