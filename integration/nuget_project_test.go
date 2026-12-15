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
