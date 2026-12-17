package integration_test

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/report"
	"github.com/Pirikara/Ravel/internal/sbomschema"
)

func TestToolSourcesRemainOnTheirOwnLockEntry(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "mise.lock", `[[tools.cli]]
version="1.2.3"
backend="npm:@sample/cli"
provenance={repository="github.com/example/cli"}
[tools.cli."platforms.linux-x64"]
url="https://user:private@mirror.example/repo/@sample/cli/-/cli-1.2.3.tgz?auth=private#private"
url_api="https://mirror.example/api/file?key=private"
additional_artifacts=[{url="https://mirror.example/additional?key=private"}]
[tools.cli."platforms.macos-arm64"]
url="https://mirror.example/repo/@sample/cli/-/cli-1.2.3.tgz"
[[tools.cli]]
version="1.2.3"
backend="npm:@sample/cli"
[tools.cli.platforms.linux-x64]
url="https://other.example/@sample/cli/-/cli-1.2.3.tgz"
[[tools.node]]
version="22.10.0"
backend="core:node"
[tools.node."platforms.linux-arm64"]
url="https://runtime.example/node.tgz"
`)
	file := filepath.Join(root, "mise.lock")
	doc, msg, code := runtimeTestScan(t, file)
	if code != 0 || len(doc.Tools) != 2 || len(doc.Runtimes) != 1 || len(doc.Components)+len(doc.Development)+len(doc.Origins) != 0 {
		t.Fatalf("%d %s %+v", code, msg, doc)
	}
	a, b := doc.Tools[0], doc.Tools[1]
	if len(a.Sources) != 6 || len(b.Sources) != 2 || !strings.HasPrefix(a.PURL, "pkg:npm/%40sample/cli@1.2.3?repository_url=") || a.PURL == b.PURL || a.Sources[5].SafeURL != "https://mirror.example/repo" || b.Sources[1].SafeURL != "https://other.example" {
		t.Fatalf("source identity mismatch %+v %+v", a, b)
	}
	if !a.Sources[0].Redacted || a.Sources[3].Redacted || a.Sources[0].Platform != "linux-x64" || a.Sources[1].Kind != "download_api" || a.Sources[2].Kind != "additional_download" || a.Sources[3].Platform != "macos-arm64" || a.Sources[4].SafeURL != "https://github.com/example/cli" || a.Sources[4].Status != "recorded_provenance" || a.Sources[5].Status != "artifact_inferred" {
		t.Fatalf("%+v", a.Sources)
	}
	if len(doc.Runtimes[0].Sources) != 1 || doc.Runtimes[0].Sources[0].SafeURL != "https://runtime.example/node.tgz" {
		t.Fatalf("%+v", doc.Runtimes)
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
		if strings.Contains(string(data), "private") || !strings.Contains(string(data), "https://github.com/example/cli") || !strings.Contains(string(data), "https://mirror.example/repo") || !strings.Contains(string(data), "linux-x64") {
			t.Fatalf("unexpected %s sources: %s", format, data)
		}
		if format == "cyclonedx-json" {
			var bom struct {
				Metadata struct {
					Component struct {
						Properties []struct{ Name, Value string }
					}
				}
			}
			if err := json.Unmarshal(data, &bom); err != nil {
				t.Fatal(err)
			}
			var tools []model.VersionRequirement
			for _, p := range bom.Metadata.Component.Properties {
				if p.Name != "ravel:toolRequirement" {
					continue
				}
				var v model.VersionRequirement
				if err := json.Unmarshal([]byte(p.Value), &v); err != nil {
					t.Fatal(err)
				}
				tools = append(tools, v)
			}
			if !reflect.DeepEqual(doc.Tools, tools) {
				t.Fatalf("sources lost %+v", tools)
			}
		}
	}
}

func TestToolSourceAuthority(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, ".tool-versions", "pnpm 12.15.0\n")
	runtimeTestWrite(t, root, "package.json", `{"packageManager":"pnpm@12.15.0"}`)
	runtimeTestWrite(t, root, "mise.toml", `[tools]
"npm:cli"="latest"
"github:example/releases"="v2"
"gem:other"={version="2",source="https://user:private@rubygems.example/custom"}
"pypi:black"={version="24",registry_url="https://python.example/simple/{}/"}
"pypi:custom"={version="24",registry_url="{{env.REGISTRY}}"}
`)
	doc, msg, code := runtimeTestScan(t, root)
	if code != 0 || len(doc.Tools) != 7 {
		t.Fatalf("%d %s %+v", code, msg, doc)
	}
	for _, v := range doc.Tools {
		if filepath.Base(v.Evidence.InputPath) == ".tool-versions" || v.Name == "pypi:custom" {
			if v.PURL != "" || len(v.Sources) != 0 {
				t.Fatalf("unsubstantiated source %+v", v)
			}
			continue
		}
		if len(v.Sources) != 1 {
			t.Fatalf("%+v", v)
		}
		s := v.Sources[0]
		switch v.Name {
		case "pnpm":
			if v.PURL != "pkg:npm/pnpm@12.15.0" || v.PURLBasis != "ecosystem_inferred" || s.Status != "ecosystem_inferred" {
				t.Fatal(v)
			}
		case "npm:cli":
			if v.PURL != "" || s.SafeURL != "https://registry.npmjs.org" {
				t.Fatal(v)
			}
		case "github:example/releases":
			if s.Kind != "release_repository" || s.SafeURL != "https://github.com/example/releases" {
				t.Fatal(v)
			}
		case "gem:other":
			if s.Status != "declared" || s.SafeURL != "https://rubygems.example/custom" {
				t.Fatal(v)
			}
		case "pypi:black":
			if s.Status != "declared" || s.SafeURL != "https://python.example/simple" {
				t.Fatal(v)
			}
		default:
			t.Fatal(v)
		}
	}
	runtimeTestWrite(t, root, "package.json", `{"packageManager":"yarn@https://user:private@mirror.example/cli.tgz?token=private#private"}`)
	doc, msg, code = runtimeTestScan(t, filepath.Join(root, "package.json"))
	if code != 0 || len(doc.Tools) != 1 || doc.Tools[0].Requirement != "https://mirror.example/cli.tgz" || doc.Tools[0].PURL != "" || len(doc.Tools[0].Sources) != 1 || doc.Tools[0].Sources[0].Kind != "download_url" {
		t.Fatalf("%d %s %+v", code, msg, doc.Tools)
	}
}

func TestInstallerAndPackagingSourcesAreNotUpstream(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, ".prototools", "test-cli='2.0'\n[plugins.tools]\ntest-cli='https://example.org/plugin.wasm'\n")
	runtimeTestWrite(t, root, "mise.toml", "[tools]\nnode='24'\n[plugins]\nnode='https://example.org/custom.git'\n")
	runtimeTestWrite(t, root, "devbox.lock", `{"packages":{"tool@latest":{"source":"devbox-search","version":"1.2.0","resolved":"github:NixOS/nixpkgs/0123456789abcdef0123456789abcdef01234567#tool"}}}`)
	doc, msg, code := runtimeTestScan(t, root)
	if code != 0 || len(doc.Tools) != 3 || len(doc.Runtimes)+len(doc.Development) > 0 {
		t.Fatalf("%d %s %+v", code, msg, doc)
	}
	for _, v := range doc.Tools {
		kind := "installer_plugin"
		if v.Name == "tool" {
			kind = "packaging_repository"
		}
		if v.PURL != "" || len(v.Sources) != 1 || v.Sources[0].Kind != kind || v.Sources[0].Status != "declared" {
			t.Fatal(v)
		}
	}
}

func TestCorepackIntegrityAndPartialDevEngines(t *testing.T) {
	root := t.TempDir()
	scan := func(digit string) model.Document {
		hash := "sha512." + strings.Repeat(digit, 128)
		runtimeTestWrite(t, root, "package.json", `{"engines":{"node":">=20"},"packageManager":"pnpm@12.15.0+`+hash+`","devEngines":{"packageManager":"invalid","runtime":{"name":"node","version":">=22"}}}`)
		doc, msg, code := runtimeTestScan(t, root)
		if code != 0 || len(doc.Runtimes) != 2 || len(doc.Tools) != 1 || doc.Tools[0].Integrity != hash || doc.Tools[0].PURL != "pkg:npm/pnpm@12.15.0" {
			t.Fatalf("%d %s %+v", code, msg, doc)
		}
		for _, issue := range doc.Coverage.Issues {
			if issue.Code == "runtime_declaration_invalid" && issue.Name == "/devEngines/packageManager" {
				return doc
			}
		}
		t.Fatalf("missing field diagnostic: %+v", doc.Coverage.Issues)
		return doc
	}
	diff := report.Compare(scan("a"), scan("b"))
	if len(diff.AddedTools) != 1 || len(diff.RemovedTools) != 1 || len(diff.AddedRuntimes)+len(diff.RemovedRuntimes) != 0 {
		t.Fatal(diff)
	}
}

func TestMiseRegistryOverride(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "mise.toml", `[settings.pypi]
registry_url="https://packages.example/{}/json"
[tools]
"pypi:example"={version="1.2.3",registry_url="https://mirror.example"}
`)
	runtimeTestWrite(t, root, "mise.lock", `[[tools.cli]]
backend="npm:cli"
version="1.2.3"
options={registry_url="https://mirror.example"}
[tools.cli.platforms.linux-x64]
url="https://registry.npmjs.org/cli/-/cli-1.2.3.tgz"
`)
	doc, msg, code := runtimeTestScan(t, root)
	if code != 0 || len(doc.Tools) != 2 {
		t.Fatalf("%d %s %+v", code, msg, doc)
	}
	for _, tool := range doc.Tools {
		if len(tool.Sources) == 0 {
			t.Fatal(tool)
		}
		r := tool.Sources[len(tool.Sources)-1]
		if r.Kind != "registry" || r.Status != "declared" || r.SafeURL != "https://mirror.example" {
			t.Fatal(tool)
		}
		if tool.Name == "npm:cli" && (len(tool.Sources) != 2 || tool.Sources[0].Kind != "download_url" || !strings.Contains(tool.PURL, "mirror.example")) {
			t.Fatal(tool)
		}
	}
}
