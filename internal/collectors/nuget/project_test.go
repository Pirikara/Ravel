package nuget

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func putProject(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProjectCentralBoundaries(t *testing.T) {
	outer := t.TempDir()
	root := filepath.Join(outer, "repo")
	app := putProject(t, filepath.Join(root, "src", "App.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
 <ItemGroup>
 <PackageReference Include="example.CORE" />
 <PackageReference Include="Dev" VersionOverride="[4.1.0]" PrivateAssets="all" />
 <PackageReference Include="Range" />
 <ProjectReference Include="../Utility/Utility.csproj"/>
 </ItemGroup></Project>`)
	const central = `<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
 <CoreVersion>2.0.0-rc.1</CoreVersion></PropertyGroup><ItemGroup>
 <PackageVersion Include="Example.Core" Version="[$(CoreVersion)]"/>
 <PackageVersion Include="Dev" Version="[1.0]"/>
 <PackageVersion Include="Range" Version="1.0.0"/>
 <PackageVersion Include="Unused" Version="[9.9.9]"/>
 <GlobalPackageReference Include="Tool" Version="[2.0.0]"/>
 </ItemGroup></Project>`
	putProject(t, filepath.Join(outer, "Directory.Packages.props"), central)
	doc, err := CollectProject(app, "demo", root)
	if err != nil || len(doc.Sources) != 0 || len(doc.Components) != 3 || doc.Components[0].Version != "" {
		t.Fatal(err, doc)
	}
	props := putProject(t, filepath.Join(root, "Directory.Packages.props"), central)
	doc, err = CollectProject(app, "demo", root)
	if err != nil || len(doc.Components) != 4 || len(doc.Edges) != 4 || doc.Coverage.GraphState != "partial" || len(doc.Origins) > 0 {
		t.Fatal(err, doc)
	}
	expected := map[string]string{"Tool": "2.0.0", "example.CORE": "2.0.0-rc.1", "Dev": "4.1.0", "Range": ""}
	for _, c := range doc.Components {
		v, ok := expected[c.Name]
		if !ok || c.Version != v {
			t.Fatal(c)
		}
		delete(expected, c.Name)
		if c.Name == "example.CORE" && (len(c.Evidence) != 2 || c.Evidence[0].InputPath != app || c.Evidence[1].InputPath != props || c.Evidence[1].Method != "manifest-analysis") {
			t.Fatal(c)
		}
		if c.Name == "Range" && (!strings.Contains(c.Context, "requirement=1.0.0") || c.PURL != "") {
			t.Fatal(c)
		}
		if c.Name == "Dev" && (!strings.Contains(c.Context, "privateAssets=all") || len(c.Evidence) != 1) {
			t.Fatal(c)
		}
	}
	for _, e := range doc.Edges {
		if e.From != "root" || e.Kind != "direct" || e.Condition != "tfm=net8.0" {
			t.Fatal(e)
		}
	}
	putProject(t, filepath.Join(root, "src", "Directory.Packages.props"), `<Project/>`)
	doc, err = CollectProject(app, "demo", root)
	if err != nil || len(doc.Components) != 3 || doc.Components[0].Version != "" {
		t.Fatal(err, doc)
	}
}

func TestProjectConditionalAndUnknown(t *testing.T) {
	dir := t.TempDir()
	putProject(t, filepath.Join(dir, "Directory.Build.props"), `<Project><PropertyGroup>
 <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
 <CentralPackageVersionOverrideEnabled>false</CentralPackageVersionOverrideEnabled>
 </PropertyGroup></Project>`)
	putProject(t, filepath.Join(dir, "Directory.Packages.props"), `<Project>
 <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'"><PackageVersion Include="Core" Version="[2.0]"/></ItemGroup>
 <ItemGroup><PackageVersion Include="Core" Version="[3.0]" Condition="'$(TargetFramework)' == 'net9.0'"/>
 <PackageVersion Include="Code" Version="[$(Unknown)]"/></ItemGroup></Project>`)
	app := putProject(t, filepath.Join(dir, "App.fsproj"), `<Project>
 <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
 <ItemGroup><PackageReference Include="Core"/><PackageReference Include="Code"/>
 <PackageReference Include="Disabled" VersionOverride="[3.0]"/>
 <PackageReference Include="$(NotKnown)"/><PackageReference Update="Other" Version="[1.0]"/></ItemGroup></Project>`)
	doc, err := CollectProject(app, "demo", dir)
	if err != nil || len(doc.Components) != 4 {
		t.Fatal(err, doc)
	}
	for i, c := range doc.Components {
		if c.Platform != "" {
			t.Fatal(c)
		}
		if c.Name == "Core" {
			if !strings.Contains(doc.Edges[i].Condition, "TargetFramework") || c.Version == "" {
				t.Fatal(c, doc.Edges)
			}
		} else if c.Version != "" || c.PURL != "" {
			t.Fatal(c)
		}
	}
}

func TestProjectLocalDeclarations(t *testing.T) {
	dir := t.TempDir()
	app := putProject(t, filepath.Join(dir, "App.vbproj"), `<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><ItemGroup>
 <PackageReference Include="Exact"><Version>[1.2.3]</Version></PackageReference>
 <PackageReference Include="Interval" Version="[1.0,2.0)" />
 <PackageReference Include="Floating" Version="3.*" />
 <PackageReference Include="Unknown" Version="$(Unresolved)" />
 </ItemGroup></Project>`)
	doc, err := CollectProject(app, "demo", dir)
	if err != nil || len(doc.Components) != 4 {
		t.Fatal(err, doc)
	}
	for _, c := range doc.Components {
		if c.Name == "Unknown" && !strings.Contains(c.Context, "requirement-expression=$(Unresolved)") {
			t.Fatal(c)
		}
		if c.Name == "Exact" {
			if c.Version != "1.2.3" || c.PURLBasis != "ecosystem_inferred" {
				t.Fatal(c)
			}
		} else if c.Version != "" || c.PURL != "" {
			t.Fatal(c)
		}
	}
	for _, input := range []string{"<Project>", "<packages/>"} {
		putProject(t, app, input)
		if _, err := CollectProject(app, "demo", dir); err == nil {
			t.Fatal("accepted", input)
		}
	}
}

func TestProjectDuplicateManagedVersions(t *testing.T) {
	dir := t.TempDir()
	putProject(t, filepath.Join(dir, "Directory.Packages.props"), `<Project>
 <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
 <ItemGroup>
 <PackageVersion Include="One" Version="[1.0]"/>
 <PackageVersion Include="one" Version="[2.0]"/>
 </ItemGroup></Project>`)
	app := putProject(t, filepath.Join(dir, "App.csproj"), `<Project><ItemGroup><PackageReference Include="One"/></ItemGroup></Project>`)
	doc, err := CollectProject(app, "demo", dir)
	if err != nil || len(doc.Components) != 1 || doc.Components[0].Version != "" {
		t.Fatal(err, doc)
	}
}

func TestProjectExplicitParentProps(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "src")
	putProject(t, filepath.Join(root, "Directory.Build.props"), `<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup></Project>`)
	putProject(t, filepath.Join(dir, "Directory.Packages.props"), `<Project><ItemGroup><PackageVersion Include="A" Version="[1.0]"/></ItemGroup></Project>`)
	app := putProject(t, filepath.Join(dir, "App.csproj"), `<Project><ItemGroup><PackageReference Include="A"/></ItemGroup></Project>`)
	const parent = `<Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))"/>`
	for _, tc := range []struct{ body, scope, want string }{
		{parent, root, "1.0"}, {parent, dir, ""}, {"", root, ""},
		{"<PropertyGroup/>" + parent, root, ""},
		{strings.Replace(parent, "<Import ", "<Import Condition='false' ", 1), root, ""},
	} {
		putProject(t, filepath.Join(dir, "Directory.Build.props"), "<Project>"+tc.body+"</Project>")
		doc, err := CollectProject(app, "test", tc.scope)
		if err != nil || len(doc.Components) != 1 || doc.Components[0].Version != tc.want {
			t.Fatal(tc, err, doc)
		}
	}
}
