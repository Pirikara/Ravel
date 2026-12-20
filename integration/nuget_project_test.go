package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestNuGetProjectDiscovery(t *testing.T) {
	root := t.TempDir()
	write := func(path, body string) string {
		t.Helper()
		file := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		return file
	}
	scan := func(input string, opts ...string) model.Document {
		t.Helper()
		out, err := exec.Command(executable, append([]string{"scan", input, "--format", "ravel-json"}, opts...)...).Output()
		if err != nil {
			t.Fatal(err)
		}
		var d model.Document
		if err := json.Unmarshal(out, &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	props := write("Directory.Packages.props", `<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup>
 <PackageVersion Include="Used" Version="[1.2.3]"/>
 <PackageVersion Include="Unused" Version="[2.3.4]"/>
 </ItemGroup></Project>`)
	a := write("src/A.csproj", `<Project><ItemGroup><PackageReference Include="Used"/></ItemGroup></Project>`)
	d := scan(root, "--recursive", "--all")
	if len(d.Components) != 1 || d.Components[0].Version != "1.2.3" || d.Components[0].Name != "Used" {
		t.Fatal(d)
	}
	for _, target := range []string{a, filepath.Dir(a)} {
		local := scan(target)
		if len(local.Components) != 1 || local.Components[0].Version != "" {
			t.Fatal(local)
		}
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		data, err := exec.Command(executable, "scan", root, "--recursive", "--all", "--format", format).Output()
		if err != nil || !json.Valid(data) || !strings.Contains(string(data), "Used") || strings.Contains(string(data), "Unused") {
			t.Fatal(format, err)
		}
	}
	for _, flag := range []string{"--output", "--report"} {
		cmd := exec.Command(executable, "scan", root, "--all", "--recursive", flag, props)
		if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(executable, "scan", root, "--all", "--recursive", "--strict")
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 3 {
		t.Fatal(err)
	}
	write("src/B.fsproj", `<Project><ItemGroup><PackageReference Include="Used"/></ItemGroup></Project>`)
	if err := exec.Command(executable, "scan", filepath.Dir(a)).Run(); err == nil {
		t.Fatal("ambiguous projects accepted")
	}
	if d := scan(root, "--recursive", "--all"); len(d.Components) != 2 || d.Components[0].ID == d.Components[1].ID {
		t.Fatal(d)
	}
	write("src/packages.config", `<packages><package id="Legacy" version="3.0.0"/></packages>`)
	if d := scan(root, "--all", "--recursive"); len(d.Components) != 3 {
		t.Fatal(d)
	}
	write("src/packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"Resolved":{"type":"Direct","resolved":"2.3.4"}}}}`)
	if d := scan(root, "--all", "--recursive"); len(d.Components) != 1 || d.Components[0].Name != "Resolved" {
		t.Fatal(d)
	}
}

func TestNuGetReferencedProjectRestore(t *testing.T) {
	const parent = `<Project><ItemGroup><ProjectReference Include="lib\Leaf.csproj"/></ItemGroup></Project>`
	const child = `<Project><PropertyGroup><PackageId>Fixture.Child</PackageId><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Example" Version="1.0.0"/></ItemGroup></Project>`
	const target = `{"Fixture.Child":{"type":"Project","dependencies":{"Example":"[1.0.0, )"}},"Example":{"type":"Transitive","resolved":"1.1.0"}}`
	const lock = `{"version":1,"dependencies":{"net8.0":` + target + `}}`
	const assetsTarget = `{"Fixture.Child/1.0.0":{"type":"project","dependencies":{"Example":"1.0.0"}},"Example/1.1.0":{"type":"package"}}`
	const assets = `{"version":3,"targets":{"net8.0":` + assetsTarget + `,"net8.0/linux-x64":` + assetsTarget + `},"libraries":{"Fixture.Child/1.0.0":{"type":"project","msbuildProject":"lib/Leaf.csproj"}},"projectFileDependencyGroups":{"net8.0":["Fixture.Child >= 1.0.0"]}}`
	twoTFM := strings.NewReplacer("TargetFramework", "TargetFrameworks", "net8.0", "net8.0;net9.0").Replace(child)
	twoLocks := `{"version":2,"dependencies":{"net8.0":` + target + `,"net9.0":` + strings.Replace(target, "1.1.0", "1.2.0", 1) + `}}`
	for _, tc := range []struct {
		name, parent, child, restore string
		targets                      int
		separate                     bool
	}{
		{"lock", parent, child, lock, 1, false},
		{"normalized exact pin in lock", parent, strings.Replace(child, "1.0.0", "[1.1]", 1), strings.Replace(lock, "[1.0.0, )", "[1.1.0, 1.1.0]", 1), 1, false},
		{"assets and RID", parent, child, assets, 2, false},
		{"framework-specific versions", parent, twoTFM, twoLocks, 2, false},
		{"only one parent target references child", parent, child, `{"version":2,"dependencies":{"net8.0":` + target + `,"net9.0":{}}}`, 1, false},
		{"shared between projects", parent, child, strings.Replace(lock, `"Fixture.Child":`, `"Sibling":{"type":"Project","dependencies":{"Example":"1.0.0"}},"Fixture.Child":`, 1), 1, true},
		{"duplicate reference", strings.Replace(parent, "</ItemGroup>", `<ProjectReference Include="lib/Leaf.csproj"/></ItemGroup>`, 1), child, lock, 1, true},
		{"absent framework", parent, twoTFM, lock, 1, true},
		{"assets path disagrees", parent, child, strings.Replace(assets, "lib/Leaf", "other/Leaf", 1), 2, true},
		{"no project reference", "<Project/>", child, lock, 1, true},
		{"unrelated child", strings.Replace(parent, "Leaf", "Other", 1), child, lock, 1, true},
		{"different package id", parent, strings.Replace(child, "Fixture.Child", "Other", 1), lock, 1, true},
		{"different requirement", parent, strings.Replace(child, "1.0.0", "1.0.1", 1), lock, 1, true},
		{"unsatisfied minimum", parent, child, strings.Replace(lock, "1.1.0", "0.9.0", 1), 1, true},
		{"conditional reference", strings.Replace(parent, "Include=", `Condition="flag" Include=`, 1), child, lock, 1, true},
		{"conditional package", parent, strings.Replace(child, "Include=", `Condition="flag" Include=`, 1), lock, 1, true},
		{"incomplete restore", parent, strings.Replace(child, "</ItemGroup>", `<PackageReference Include="Other" Version="2"/></ItemGroup>`, 1), lock, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			file := "packages.lock.json"
			if strings.Contains(tc.restore, `"targets"`) {
				file = "obj/project.assets.json"
			}
			for name, body := range map[string]string{"App.csproj": tc.parent, "lib/Leaf.csproj": tc.child, file: tc.restore} {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0644); err != nil {
					t.Fatal(err)
				}
			}
			scan := func(args ...string) model.Document {
				out, err := exec.Command(executable, append([]string{"scan", root, "--all", "--recursive", "--format", "ravel-json"}, args...)...).Output()
				if err != nil {
					t.Fatal(err)
				}
				var d model.Document
				if err := json.Unmarshal(out, &d); err != nil {
					t.Fatal(err)
				}
				return d
			}
			d := scan()
			declared, restored := 0, 0
			byID := map[string]model.Component{}
			for _, c := range d.Components {
				byID[c.ID] = c
				if c.Name != "Example" {
					continue
				}
				if c.Version == "" {
					declared++
					continue
				}
				restored++
				if tc.separate {
					if len(c.Evidence) != 1 || c.Context != "" {
						t.Fatalf("incorrectly joined %#v", c)
					}
					continue
				}
				requirement := "1.0.0"
				if strings.Contains(tc.child, `Version="[1.1]"`) {
					requirement = "[1.1]"
				}
				if c.Context != "nuget=resolved;requirement="+requirement || len(c.Evidence) != 2 || c.Evidence[1].Collector != "nuget-project" || c.Evidence[1].InputDigest == "" || filepath.Base(c.Evidence[1].InputPath) != "Leaf.csproj" {
					t.Fatalf("lost declaration: %#v", c)
				}
				want := "1.1.0"
				if c.Platform == "net9.0" {
					want = "1.2.0"
				}
				if c.Version != want {
					t.Fatalf("wrong resolution %#v", c)
				}
			}
			if restored != tc.targets || (declared == 1) != tc.separate || declared > 1 {
				t.Fatalf("unexpected inventory %#v", d.Components)
			}
			for _, name := range []string{"App.csproj", "lib/Leaf.csproj"} {
				path := filepath.Join(root, name)
				for _, flag := range []string{"--output", "--report"} {
					cmd := exec.Command(executable, "scan", root, "--all", "--recursive", flag, path)
					if cmd.Run() == nil || cmd.ProcessState.ExitCode() != 2 {
						t.Fatalf("missing %s input guard for %s", flag, name)
					}
				}
			}
			if tc.separate {
				return
			}
			if len(d.Edges) != 2*tc.targets {
				t.Fatal(d.Edges)
			}
			var restore struct {
				Dependencies map[string]json.RawMessage
				Targets      map[string]json.RawMessage
			}
			if err := json.Unmarshal([]byte(tc.restore), &restore); err != nil {
				t.Fatal(err)
			}
			multi := len(restore.Dependencies)+len(restore.Targets) > 1
			for _, e := range d.Edges {
				from, to := byID[e.From], byID[e.To]
				want := ""
				if multi {
					want = "tfm=" + to.Platform
				}
				if e.Condition != want {
					t.Fatalf("wrong target condition %#v", e)
				}
				if e.From == "root" {
					if to.Name != "Fixture.Child" || len(to.Evidence) != 2 || filepath.Base(to.Evidence[1].InputPath) != "App.csproj" {
						t.Fatalf("lost project link %#v", e)
					}
				} else if from.Name != "Fixture.Child" || to.Name != "Example" || from.Platform != to.Platform {
					t.Fatalf("crossed targets %#v", e)
				}
			}
		})
	}
}
