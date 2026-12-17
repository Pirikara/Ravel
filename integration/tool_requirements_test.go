package integration_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbomschema"
)

func TestToolOnlyScan(t *testing.T) {
	root := t.TempDir()
	const contents = "pnpm 12.15.0\n"
	runtimeTestWrite(t, root, ".tool-versions", contents)
	file := filepath.Join(root, ".tool-versions")
	for _, tc := range []struct {
		path  string
		flags []string
	}{{file, nil}, {root, nil}, {root, []string{"--all", "--recursive"}}} {
		doc, msg, code := runtimeTestScan(t, tc.path, tc.flags...)
		if code != 0 || len(doc.Tools) != 1 || len(doc.Runtimes)+len(doc.Components)+len(doc.Edges)+doc.Coverage.Packages != 0 {
			t.Fatalf("%d %s %+v", code, msg, doc)
		}
		v := doc.Tools[0]
		if v.Name != "pnpm" || v.Requirement != "12.15.0" || v.Relation != "selection" || v.Scope != root || v.Evidence.InputPath != file || v.Evidence.Line != 1 || v.Evidence.InputDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(contents))) {
			t.Fatalf("%+v", v)
		}
	}
	for _, flags := range [][]string{{"--resolve", "--allow-exec"}, {"--configuration", "custom"}, {"--platform", "linux/amd64"}, {"--cache-dir", root}, {"--no-cache"}} {
		if _, msg, code := runtimeTestScan(t, root, flags...); code != 2 {
			t.Fatalf("%v: %d %s", flags, code, msg)
		}
	}
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		data, err := exec.Command(executable, "scan", file, "--format", format).Output()
		if err != nil {
			t.Fatal(err)
		}
		var obj any
		if err := json.Unmarshal(data, &obj); err != nil {
			t.Fatal(err)
		}
		if err := sbomschema.Validate(format, obj); err != nil {
			t.Fatal(err)
		}
		switch format {
		case "cyclonedx-json":
			var bom struct {
				Metadata struct {
					Component struct {
						Properties []struct{ Name, Value string }
					}
				}
				Components []any
			}
			if err := json.Unmarshal(data, &bom); err != nil {
				t.Fatal(err)
			}
			props := bom.Metadata.Component.Properties
			var v model.VersionRequirement
			if len(bom.Components) != 0 || len(props) != 1 || props[0].Name != "ravel:toolRequirement" || json.Unmarshal([]byte(props[0].Value), &v) != nil || v.Name != "pnpm" || v.Requirement != "12.15.0" || v.Evidence.InputPath != file {
				t.Fatalf("%s", data)
			}
		case "spdx-json":
			var spdx struct{ Packages []struct{ Comment string } }
			if err := json.Unmarshal(data, &spdx); err != nil {
				t.Fatal(err)
			}
			if len(spdx.Packages) != 1 || !strings.Contains(spdx.Packages[0].Comment, fmt.Sprintf("scope=%q", root)) || !strings.Contains(spdx.Packages[0].Comment, "Repository tool declaration (not installed): pnpm selection 12.15.0") {
				t.Fatalf("%s", data)
			}
		}
	}
}

func TestToolDeclarationsAcrossManagers(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		".tool-versions":             "nodejs 20\nmy-new-tool v1.2.3-rc.1 2.0 # comment\nmissing system path:./local ref:head ${VERSION} *\nnot-a-tool = 1.0\n./invalid 1\n",
		".prototools":                "npm='10'\nruby='3.1'\n[plugins.tools]\nruby='file://custom'\n",
		"mise.toml":                  "[tools]\nunknown={prefix='1.2',os='linux'}\n\"npm:node\"='7'\nscript='{{env.V}}'\nlocal='path:./bin'\n",
		"mise.lock":                  "[[tools.unknown]]\nversion='1.2.3'\n[[tools.js]]\nbackend='npm:node'\nversion='7.1'\n",
		".sdkmanrc":                  "maven=3.9.9\n",
		"devbox.json":                `{"packages":["example-cli@latest","github:example/go@9"]}`,
		"devbox.lock":                `{"packages":{"example-cli@latest":{"source":"devbox-search","version":"2.0.1"}}}`,
		"bin/hermit":                 "fixture",
		"bin/.my-new-tool-1.2.3.pkg": "",
		"package.json":               `{"volta":{"yarn":"4","extends":"../package.json"},"engines":{"npm":">=10"},"devEngines":{"packageManager":[{"name":"some-pm","version":"^2.1"}]},"packageManager":"pnpm@12.15.0+sha512.` + strings.Repeat("a", 128) + `","dependencies":{"not-a-tool":"1.0.0"}}`,
		"package-lock.json":          `{"name":"example","lockfileVersion":3,"packages":{"":{"name":"example"}}}`,
	}
	for name, content := range files {
		runtimeTestWrite(t, root, name, content)
	}
	want := []string{
		".tool-versions line:2 my-new-tool selection v1.2.3-rc.1",
		".tool-versions line:2 my-new-tool selection 2.0",
		".prototools npm npm selection 10",
		".prototools ruby ruby selection 3.1",
		"mise.toml tools.unknown.prefix unknown selection prefix:1.2 os=linux",
		"mise.toml tools.npm:node npm:node selection 7",
		"mise.lock tools.unknown[0].version unknown resolved 1.2.3",
		"mise.lock tools.js[0].version npm:node resolved 7.1",
		".sdkmanrc line:1 maven selection 3.9.9",
		"devbox.json /packages/0 example-cli selection latest devbox",
		"devbox.lock /packages/example-cli@latest/version example-cli resolved 2.0.1 devbox",
		"bin/.my-new-tool-1.2.3.pkg filename my-new-tool selection 1.2.3 hermit",
		"package.json /volta/yarn yarn selection 4",
		"package.json /engines/npm npm compatibility >=10",
		"package.json /devEngines/packageManager/0/version some-pm compatibility ^2.1 development",
		"package.json /packageManager pnpm selection 12.15.0",
	}
	slices.Sort(want)
	for _, input := range []string{root, filepath.Join(root, "package-lock.json")} {
		doc, msg, code := runtimeTestScan(t, input)
		if code != 0 || len(doc.Runtimes) != 1 || doc.Runtimes[0].Name != "node" || doc.Runtimes[0].Requirement != "20" {
			t.Fatalf("%d %s %+v", code, msg, doc.Runtimes)
		}
		var got []string
		for _, d := range doc.Tools {
			name, err := filepath.Rel(root, d.Evidence.InputPath)
			if err != nil {
				t.Fatal(err)
			}
			name = filepath.ToSlash(name)
			if d.Scope != root || d.Evidence.Method != "repository-declaration" || d.Evidence.InputDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(files[name]))) {
				t.Fatalf("invalid evidence %+v", d)
			}
			got = append(got, strings.TrimSpace(strings.Join([]string{name, d.Evidence.Pointer, d.Name, d.Relation, d.Requirement, d.Policy}, " ")))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("got %q\nwant %q", got, want)
		}
	}
}

func TestToolDeclarationIsScopedToLockRoot(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "nested/package-lock.json", `{"lockfileVersion":3,"packages":{"":{"engines":{"pnpm":">=10","node":">=20"}},"node_modules/demo":{"version":"1.0.0","engines":{"yarn":"2"}}}}`)
	doc, msg, code := runtimeTestScan(t, root, "--all", "--recursive")
	if code != 0 || len(doc.Tools) != 1 || doc.Tools[0].Name != "pnpm" || doc.Tools[0].Scope != filepath.Join(root, "nested") || doc.Tools[0].Evidence.Pointer != "/packages//engines/pnpm" || len(doc.Runtimes) != 1 || doc.Runtimes[0].Name != "node" || len(doc.Components) != 1 {
		t.Fatalf("%d %s %+v", code, msg, doc)
	}
}
