package nuget

import (
	"fmt"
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

func TestProjectCompoundCentralVersionScopes(t *testing.T) {
	for _, flag := range []string{"false", "true", "unknown"} {
		t.Run(flag, func(t *testing.T) {
			dir := t.TempDir()
			buildProps := filepath.Join(dir, "Directory.Build.props")
			if flag != "unknown" {
				putProject(t, buildProps, "<Project><PropertyGroup><UseV2>"+flag+"</UseV2></PropertyGroup></Project>")
			}
			putProject(t, filepath.Join(dir, "Directory.Packages.props"), `<Project>
<PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
<ItemGroup>
<PackageVersion Include="Core" Version="[1.0.0]" Condition="'$(TargetFramework)' == 'net8.0' Or ('$(TargetFramework)' == 'net9.0' And '$(UseV2)' == 'false')" />
<PackageVersion Include="Core" Version="[2.0.0]" Condition="'$(TargetFramework)' == 'net10.0' Or ('$(TargetFramework)' == 'net9.0' And '$(UseV2)' == 'true')" />
</ItemGroup></Project>`)
			project := putProject(t, filepath.Join(dir, "src", "App.csproj"), `<Project Sdk="Microsoft.NET.Sdk">
<PropertyGroup><TargetFrameworks>net8.0;net9.0;net10.0</TargetFrameworks></PropertyGroup>
<ItemGroup><PackageReference Include="Core" /></ItemGroup></Project>`)
			doc, err := CollectProject(project, "test", dir)
			if err != nil {
				t.Fatal(err)
			}
			if flag == "unknown" {
				if len(doc.Components) != 2 || len(doc.Edges) != 2 {
					t.Fatal(doc.Components, doc.Edges)
				}
				for _, edge := range doc.Edges {
					if !strings.HasPrefix(edge.Condition, "msbuild=") || strings.Contains(edge.Condition, "tfm=") {
						t.Fatalf("unavailable property acquired a concrete scope: %#v", edge)
					}
				}
				return
			}
			want := map[string]string{"net8.0": "1.0.0", "net9.0": "1.0.0", "net10.0": "2.0.0"}
			if flag == "true" {
				want["net9.0"] = "2.0.0"
			}
			if len(doc.Components) != len(want) || len(doc.Edges) != len(want) {
				t.Fatal(doc.Components, doc.Edges)
			}
			for _, c := range doc.Components {
				if version, ok := want[c.Platform]; !ok || c.Version != version {
					t.Fatalf("wrong target version: %#v", c)
				}
				delete(want, c.Platform)
				var propertyEvidence bool
				for _, ev := range c.Evidence {
					propertyEvidence = propertyEvidence || ev.InputPath == buildProps && ev.InputDigest != ""
				}
				if !propertyEvidence {
					t.Fatalf("condition lost its property input: %#v", c.Evidence)
				}
			}
		})
	}
}

func TestProjectOverlappingCentralVersionsStayUnresolvedForTheirTarget(t *testing.T) {
	dir := t.TempDir()
	putProject(t, filepath.Join(dir, "Directory.Packages.props"), `<Project>
<PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
<ItemGroup>
<PackageVersion Include="Core" Version="[1.0.0]" Condition="'$(TargetFramework)' == 'net8.0'" />
<PackageVersion Include="Core" Version="[2.0.0]" Condition="'$(TargetFramework)' == 'net8.0' Or '$(TargetFramework)' == 'net9.0'" />
</ItemGroup></Project>`)
	project := putProject(t, filepath.Join(dir, "App.csproj"), `<Project Sdk="Microsoft.NET.Sdk">
<PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
<ItemGroup><PackageReference Include="Core" /></ItemGroup></Project>`)
	doc, err := CollectProject(project, "test", dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"net8.0": "", "net9.0": "2.0.0"}
	if len(doc.Components) != len(want) {
		t.Fatal(doc.Components)
	}
	for _, component := range doc.Components {
		if version, ok := want[component.Platform]; !ok || component.Version != version {
			t.Fatalf("overlapping versions resolved incorrectly: %#v", component)
		}
		delete(want, component.Platform)
	}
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

func TestProjectItemEdits(t *testing.T) {
	dir := t.TempDir()
	putProject(t, filepath.Join(dir, "Directory.Build.props"), `<Project><ItemGroup>
 <PackageReference Include="Analyzer" Version="[1]"/>
 <PackageReference Include="Local" Version="[1]"/>
 <PackageReference Include="Unchanged" Version="[3]"/>
 </ItemGroup></Project>`)
	app := putProject(t, filepath.Join(dir, "App.csproj"), `<Project><ItemGroup>
 <PackageReference Remove="Analyzer"/>
 <PackageReference Update="local" PrivateAssets="all"><Version>[2]</Version></PackageReference>
 <PackageReference Include="No" Exclude="Other;No" Version="[1]"/>
 <PackageReference Include="Unknown" Exclude="$(Ids)" Version="[1]"/>
 <PackageReference Update="Missing" Version="[1]"/>
 <PackageReference Include="Later" Version="[5]" Exclude="Other"/>
 <PackageReference Remove="Later"/>
 <PackageReference Include="Later" Version="[6]"/>
 </ItemGroup></Project>`)
	doc, err := CollectProject(app, "test", dir)
	if err != nil || len(doc.Components) != 3 {
		t.Fatal(err, doc)
	}
	for _, c := range doc.Components {
		if c.Version != map[string]string{"Local": "2", "Unchanged": "3", "Later": "6"}[c.Name] || c.Version == "" {
			t.Fatal(c)
		}
		if c.Name == "Local" && (len(c.Evidence) != 2 || c.Evidence[1].InputPath != app || !strings.Contains(c.Context, "privateAssets=all")) {
			t.Fatal(c)
		}
	}
}

func TestProjectCentralEdits(t *testing.T) {
	root := t.TempDir()
	putProject(t, filepath.Join(root, "Directory.Packages.props"), `<Project>
 <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
 <ItemGroup>
 <PackageVersion Include="Core" Version="[1]"/>
 <PackageVersion Include="NoVersion" Version="[1]"/>
 <PackageVersion Include="Skip" Exclude="Skip" Version="[1]"/>
 <GlobalPackageReference Include="Tool" Version="[1]"/>
 <GlobalPackageReference Include="Unused" Version="[1]"/>
 <GlobalPackageReference Include="Excluded" Exclude="Excluded" Version="[1]"/>
 </ItemGroup></Project>`)
	child := putProject(t, filepath.Join(root, "src", "Directory.Packages.props"), `<Project>
 <Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Packages.props', '$(MSBuildThisFileDirectory)../'))"/>
 <ItemGroup>
 <PackageVersion Update="Core" Version="[2]"/>
 <PackageVersion Remove="NoVersion"/>
 <GlobalPackageReference Update="Tool" Version="[3]"/>
 <GlobalPackageReference Remove="Unused"/>
 </ItemGroup></Project>`)
	app := putProject(t, filepath.Join(root, "src", "App.csproj"), `<Project><ItemGroup>
 <PackageReference Include="Core"/><PackageReference Include="NoVersion"/><PackageReference Include="Skip"/>
 <PackageReference Remove="Tool"/>
 </ItemGroup></Project>`)
	doc, err := CollectProject(app, "test", root)
	if err != nil || len(doc.Components) != 4 {
		t.Fatal(err, doc)
	}
	want := map[string]string{"Tool": "3", "Core": "2", "NoVersion": "", "Skip": ""}
	for _, c := range doc.Components {
		if v, ok := want[c.Name]; !ok || v != c.Version {
			t.Fatal(c)
		}
		if c.Version != "" && c.Evidence[len(c.Evidence)-1].InputPath != child {
			t.Fatal(c)
		}
		delete(want, c.Name)
	}
}

func TestProjectConditionalEdits(t *testing.T) {
	dir := t.TempDir()
	app := putProject(t, filepath.Join(dir, "App.csproj"), `<Project><ItemGroup>
 <PackageReference Include="A" Version="[1]"/><PackageReference Include="B" Version="[2]"/>
 <PackageReference Update="A" Version="[3]" Condition="test"/>
 <PackageReference Remove="B" Condition="other"/>
 </ItemGroup></Project>`)
	doc, err := CollectProject(app, "test", dir)
	if err != nil || len(doc.Components) != 2 || doc.Components[0].Version != "" || doc.Components[0].PURL != "" || !strings.Contains(doc.Edges[1].Condition, "!((other))") {
		t.Fatal(err, doc)
	}
	putProject(t, app, `<Project><ItemGroup><PackageReference Remove="$(Other)"/></ItemGroup></Project>`)
	if _, err := CollectProject(app, "test", dir); err == nil {
		t.Fatal("accepted dynamic edit")
	}
}

func TestProjectLimits(t *testing.T) {
	dir := t.TempDir()
	var versions strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&versions, `<PackageVersion Include="A" Condition="target%d" Version="[1]"/>`, i)
	}
	putProject(t, filepath.Join(dir, "Directory.Packages.props"), `<Project>
 <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
 <ItemGroup>`+versions.String()+`</ItemGroup></Project>`)
	for n, msg := range map[int]string{82: "component limit", maxProjectItems: "declaration limit"} {
		app := putProject(t, filepath.Join(dir, "App.csproj"), "<Project><ItemGroup>"+strings.Repeat(`<PackageReference Include="A"/>`, n)+"</ItemGroup></Project>")
		if doc, err := CollectProject(app, "test", dir); err == nil || !strings.Contains(err.Error(), msg) || len(doc.Components) != 0 {
			t.Fatal(n, err)
		}
	}
}
