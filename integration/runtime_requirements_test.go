package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func runtimeTestWrite(t *testing.T, root, name, content string) {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runtimeTestScan(t *testing.T, root string, flags ...string) (model.Document, string, int) {
	t.Helper()
	output := filepath.Join(t.TempDir(), "result.json")
	args := append([]string{"scan", root, "--format", "ravel-json", "--output", output}, flags...)
	message, err := exec.Command(executable, args...).CombinedOutput()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return model.Document{}, string(message), exit.ExitCode()
		}
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var doc model.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc, string(message), 0
}

func TestRepositoryRuntimeRequirementsAcrossProjects(t *testing.T) {
	root := t.TempDir()
	lock, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "npm-v2", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	runtimeTestWrite(t, root, "package-lock.json", string(lock))
	runtimeTestWrite(t, root, "package.json", `{"name":"npm-v2-sample","engines":{"node":">=20 <23"}}`)
	runtimeTestWrite(t, root, ".nvmrc", "v22.4.1\n")
	runtimeTestWrite(t, root, ".tool-versions", "nodejs 22.4.1\nruby 3.3.0\n")
	runtimeTestWrite(t, root, "services/go/go.mod", "module example.com/service\n\ngo 1.24.0\ntoolchain go1.24.3\n")
	runtimeTestWrite(t, root, "services/workspace/go.work", "go 1.25.0\ntoolchain go1.25.1\n")
	runtimeTestWrite(t, root, "services/python/.python-version", "3.12.4\n")
	runtimeTestWrite(t, root, "services/python/pyproject.toml", "[project]\nname = 'service'\nversion = '0.1.0'\nrequires-python = '>=3.12'\n")
	runtimeTestWrite(t, root, "services/rust/Cargo.toml", "[package]\nname = 'service'\nversion = '0.1.0'\nrust-version = '1.82'\n")
	runtimeTestWrite(t, root, "services/rust/rust-toolchain.toml", "[toolchain]\nchannel = '1.84.0'\n")
	runtimeTestWrite(t, root, "services/dotnet/global.json", `{"sdk":{"version":"9.0.100","rollForward":"latestFeature"}}`)
	runtimeTestWrite(t, root, "services/swift/Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\n")
	runtimeTestWrite(t, root, "services/dart/pubspec.yaml", "name: demo\nenvironment:\n  sdk: ^3.5.0\n")

	single, message, code := runtimeTestScan(t, root)
	if code != 0 || single.Coverage.Packages == 0 || len(single.Runtimes) != 4 {
		t.Fatalf("single-project runtime scan failed: code=%d message=%s runtimes=%#v", code, message, single.Runtimes)
	}
	doc, message, code := runtimeTestScan(t, root, "--all", "--recursive")
	if code != 0 {
		t.Fatalf("recursive runtime scan failed: code=%d message=%s", code, message)
	}
	want := map[string]bool{
		"node|compatibility|>=20 <23":  false,
		"node|selection|v22.4.1":       false,
		"python|selection|3.12.4":      false,
		"python|compatibility|>=3.12":  false,
		"go|minimum|1.24.0":            false,
		"go|suggested|1.24.3":          false,
		"go|minimum|1.25.0":            false,
		"go|suggested|1.25.1":          false,
		"rust|minimum|1.82":            false,
		"rust|selection|1.84.0":        false,
		"dotnet-sdk|selection|9.0.100": false,
		"swift-tools|minimum|6.0":      false,
		"dart|compatibility|^3.5.0":    false,
	}
	for _, requirement := range doc.Runtimes {
		key := requirement.Name + "|" + requirement.Relation + "|" + requirement.Requirement
		if _, ok := want[key]; ok {
			want[key] = true
		}
		if requirement.Scope == "" || requirement.Evidence.InputPath == "" || !strings.HasPrefix(requirement.Evidence.InputDigest, "sha256:") || requirement.Evidence.Method != "repository-declaration" {
			t.Fatalf("runtime evidence is incomplete: %#v", requirement)
		}
		if requirement.Name == "dotnet-sdk" && requirement.Policy != "latestFeature" {
			t.Fatalf(".NET SDK roll-forward policy was lost: %#v", requirement)
		}
	}
	for requirement, found := range want {
		if !found {
			t.Errorf("missing runtime declaration %s", requirement)
		}
	}
	if len(doc.Runtimes) < len(want) {
		t.Fatalf("runtime declarations were lost: %#v", doc.Runtimes)
	}
}

func TestRuntimeOnlyRepositoryAndStandardExports(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, ".nvmrc", "lts/*\n")
	runtimeTestWrite(t, root, ".python-version", "3.12.4\n")
	doc, message, code := runtimeTestScan(t, root)
	if code != 0 || doc.Coverage.Manager != "runtime" || doc.Coverage.Packages != 0 || doc.Coverage.GraphState != "unknown" || len(doc.Runtimes) != 2 {
		t.Fatalf("runtime-only repository failed: code=%d message=%s doc=%#v", code, message, doc)
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		output := filepath.Join(t.TempDir(), "sbom.json")
		message, err := exec.Command(executable, "scan", root, "--format", format, "--output", output).CombinedOutput()
		if err != nil {
			t.Fatalf("%s export failed: %v %s", format, err, message)
		}
		data, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		if format == "cyclonedx-json" {
			validateRuntimeCycloneDX(t, data, doc.Runtimes)
		} else {
			var output struct {
				Packages []struct {
					Comment string `json:"comment"`
				} `json:"packages"`
			}
			if err := json.Unmarshal(data, &output); err != nil || len(output.Packages) == 0 || !strings.Contains(output.Packages[0].Comment, "node selection lts/*") {
				t.Fatalf("SPDX runtime declaration missing: %v %s", err, data)
			}
		}
	}
	if _, message, code := runtimeTestScan(t, root, "--output", filepath.Join(root, ".nvmrc")); code != 2 || !strings.Contains(message, "cannot overwrite") {
		t.Fatalf("runtime declaration could be overwritten: code=%d message=%s", code, message)
	}
}

func TestMiseRuntimeDeclarations(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "mise.toml", `[tools]
golang = "1.27"
node = ["22", {version = "lts", os = ["linux", "macos"]}]
"core:bun" = {prefix = "1.2", os = "linux/arm64"}
ruby = "{{ env.RUBY_VERSION }}"
python = {path = "./local-python"}
deno = "system"
"npm:node" = "9"
ripgrep = "14"
perl = "1"
py = "3.13"
[tool_alias]
perl = "npm:unrelated"
py = {backend = "core:python"}
[tasks.build]
run = "exit 1"
`)
	runtimeTestWrite(t, root, ".ruby-version", "3.3.6\n")
	runtimeTestWrite(t, root, "package-lock.json", `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"}}}`)
	runtimeTestWrite(t, root, "frontend/.mise.toml", `[tools]
deno = "2.3.1"
nodejs = "3.3.3"
golang = "1.2"
[tool_alias]
node = "npm:prettier"
[plugins]
go = "https://example.invalid/custom-plugin.git"
`)

	// Adding a lockfile or choosing it explicitly must preserve the declarations
	// and the location of each selection within the config.
	type declaration struct{ file, pointer, name, version, policy string }
	want := []declaration{
		{".ruby-version", "line:1", "ruby", "3.3.6", ""},
		{"mise.toml", "tools.core:bun.prefix", "bun", "prefix:1.2", "os=linux/arm64"},
		{"mise.toml", "tools.golang", "go", "1.27", ""},
		{"mise.toml", "tools.node[0]", "node", "22", ""},
		{"mise.toml", "tools.node[1].version", "node", "lts", "os=linux,macos"},
		{"mise.toml", "tools.py", "python", "3.13", ""},
	}
	nested := declaration{".mise.toml", "tools.deno", "deno", "2.3.1", ""}
	for _, tc := range []struct {
		name  string
		path  string
		flags []string
		want  []declaration
	}{
		{"directory", root, nil, want},
		{"lockfile", filepath.Join(root, "package-lock.json"), nil, want},
		{"runtime-only", filepath.Join(root, "frontend"), nil, []declaration{nested}},
		{"recursive", root, []string{"--all", "--recursive"}, append(slices.Clone(want), nested)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, msg, code := runtimeTestScan(t, tc.path, tc.flags...)
			if code != 0 {
				t.Fatalf("scan exited %d: %s", code, msg)
			}
			var got []declaration
			for _, r := range doc.Runtimes {
				e := r.Evidence
				if r.Relation != "selection" || e.Method != "repository-declaration" || !strings.HasPrefix(e.InputDigest, "sha256:") || filepath.Clean(r.Scope) != filepath.Dir(e.InputPath) {
					t.Fatalf("incomplete declaration: %#v", r)
				}
				got = append(got, declaration{filepath.Base(e.InputPath), e.Pointer, r.Name, r.Requirement, r.Policy})
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestGoManifestWithoutVendorReportsRuntimeAndMissingGraph(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "go.mod", "module example.com/demo\n\ngo 1.25.0\n\nrequire example.com/dependency v1.2.3\n")
	runtimeTestWrite(t, root, ".tool-versions", "golang 1.25.4\n")
	doc, message, code := runtimeTestScan(t, root, "--all")
	if code != 0 || doc.Coverage.Packages != 2 || doc.Coverage.GraphState != "partial" || len(doc.Runtimes) != 2 || doc.Runtimes[0].Requirement != "1.25.4" || doc.Runtimes[0].Relation != "selection" || doc.Runtimes[1].Requirement != "1.25.0" || doc.Runtimes[1].Relation != "minimum" {
		t.Fatalf("Go manifest scan failed: code=%d message=%s doc=%#v", code, message, doc)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("Go main module missing: %#v", doc.Components)
	}
	foundGap := false
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "transitive_graph_unavailable" {
			foundGap = true
		}
	}
	if !foundGap {
		t.Fatalf("missing transitive graph was not reported: %#v", doc.Coverage.Issues)
	}
	if single, message, code := runtimeTestScan(t, root); code != 0 || single.Coverage.Packages != 2 {
		t.Fatalf("Go scan did not include declared modules: code=%d message=%s", code, message)
	}
	output := filepath.Join(t.TempDir(), "go.cdx.json")
	if message, err := exec.Command(executable, "scan", root, "--all", "--output", output).CombinedOutput(); err != nil {
		t.Fatalf("Go CycloneDX scan failed: %v %s", err, message)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Metadata struct {
			Component struct {
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Name    string `json:"name"`
			PURL    string `json:"purl"`
			Version string `json:"version"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	var mainFound, selectionFound, minimumFound bool
	for _, component := range bom.Components {
		mainFound = mainFound || component.Name == "example.com/demo" && component.PURL == "pkg:golang/example.com/demo" && component.Version == ""
	}
	for _, property := range bom.Metadata.Component.Properties {
		selectionFound = selectionFound || property.Name == "ravel:runtimeRequirement" && strings.Contains(property.Value, `"requirement":"1.25.4"`) && strings.Contains(property.Value, `"relation":"selection"`)
		minimumFound = minimumFound || property.Name == "ravel:runtimeRequirement" && strings.Contains(property.Value, `"requirement":"1.25.0"`) && strings.Contains(property.Value, `"relation":"minimum"`)
	}
	if !mainFound || !selectionFound || !minimumFound {
		t.Fatalf("Go module or runtime declarations missing from CycloneDX: %s", data)
	}
}

func TestSwiftToolsVersionDoesNotBypassResolverGate(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\n")
	if _, message, code := runtimeTestScan(t, root); code != 2 || !strings.Contains(message, "--resolve") {
		t.Fatalf("SwiftPM scan did not require resolver opt-in: code=%d message=%s", code, message)
	}
	doc, message, code := runtimeTestScan(t, root, "--all")
	if code != 0 || doc.Coverage.GraphState != "partial" || len(doc.Runtimes) != 1 || doc.Runtimes[0].Name != "swift-tools" {
		t.Fatalf("Swift tools version was not available in static scan: code=%d message=%s doc=%#v", code, message, doc)
	}
}

func validateRuntimeCycloneDX(t *testing.T, data []byte, want []model.VersionRequirement) {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	for _, name := range []string{"bom-1.7.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json", "spdx.schema.json"} {
		schemaData, err := os.ReadFile(filepath.Join("..", "internal", "sbomschema", name))
		if err != nil {
			t.Fatal(err)
		}
		var schemaDoc any
		if err := json.Unmarshal(schemaData, &schemaDoc); err != nil {
			t.Fatal(err)
		}
		if err := compiler.AddResource("http://cyclonedx.org/schema/"+name, schemaDoc); err != nil {
			t.Fatal(err)
		}
	}
	schema, err := compiler.Compile("http://cyclonedx.org/schema/bom-1.7.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var output any
	if err := json.Unmarshal(data, &output); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(output); err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Metadata struct {
			Component struct {
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			} `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	var got []model.VersionRequirement
	for _, property := range bom.Metadata.Component.Properties {
		if property.Name == "ravel:runtimeRequirement" {
			var runtime model.VersionRequirement
			if err := json.Unmarshal([]byte(property.Value), &runtime); err != nil {
				t.Fatal(err)
			}
			got = append(got, runtime)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CycloneDX runtime records differ from the native scan: got %#v, want %#v", got, want)
	}
}
