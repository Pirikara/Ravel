package integration_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestRuntimeSourcesInNestedProject(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "service")
	tests := []struct{ file, text, runtime, version, relation, policy string }{
		{".travis.yml", "language: node_js\nnode_js: ['22.4.1']\nafter_script: ['go 9']", "node", "22.4.1", "selection", "ci=travis"},
		{".devcontainer/api/devcontainer.json", `{"features":{"ghcr.io/devcontainers/features/go:1":{"version":"1.24.1"},"ghcr.io/devcontainers/features/node:1":{}}}`, "go", "1.24.1", "selection", "devcontainer"},
		{".sdkmanrc", "java=21.0.4-tem\nmaven=3.9.9\n", "java", "21.0.4-tem", "selection", ""},
		{".prototools", "node='22.8.0'\nnpm='10'\nruby='9'\n[plugins.tools]\nruby='file://custom'", "node", "22.8.0", "selection", ""},
		{"runtime.txt", "python-3.11.8\n", "python", "3.11.8", "selection", ""},
		{".config/mise/config.test.toml", "[tools]\njava='21'\n", "java", "21", "selection", "config=test"},
		{"mise.lock", "[[tools.js]]\nversion='24.4.1'\nbackend='core:node'\n[[tools.node]]\nversion='9'\nbackend='npm:other'", "node", "24.4.1", "resolved", ""},
		{".fvm/fvm_config.json", `{"flutterSdkVersion":"3.16.3"}`, "flutter", "3.16.3", "selection", ""},
		{"gradle/gradle-daemon-jvm.properties", "toolchainVersion=21\n", "java", "21", "selection", "gradle-daemon"},
		{"ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 2022.3.1f1\n", "unity", "2022.3.1f1", "selection", ""},
		{"bin/.python3-3.14.2.pkg", "", "python", "3.14.2", "selection", "hermit"},
		{"devbox.lock", `{"packages":{"go@latest":{"source":"devbox-search","version":"1.27.3"},"github:x/go":{"version":"99"}}}`, "go", "1.27.3", "resolved", "devbox"},
		{"devbox.json", `{"packages":["go@1.24.1","git@2.50","github:example/go"]}`, "go", "1.24.1", "selection", "devbox"},
		{"composer.json", `{"require":{"php":"^8.3","ext-curl":"*"}}`, "php", "^8.3", "compatibility", ""},
		{"Pipfile", "[requires]\npython_version='3.12'\n", "python", "3.12", "selection", ""},
		{"setup.cfg", "[options]\npython_requires = >=3.10\n[metadata]\npython_requires = 1", "python", ">=3.10", "compatibility", ""},
		{"Project.toml", "[compat]\njulia='1.10'\n", "julia", "1.10", "compatibility", ""},
		{"elm.json", `{"type":"application","elm-version":"0.19.1"}`, "elm", "0.19.1", "compatibility", ""},
		{"gleam.toml", "gleam='>= 1.0.0'", "gleam", ">= 1.0.0", "compatibility", ""},
		{"shard.yml", "name: app\ncrystal: '>= 1.8'", "crystal", ">= 1.8", "compatibility", ""},
		{"stack.yaml", "resolver: lts-22.10\ncompiler: ghc-9.6.4", "haskell", "9.6.4", "selection", "stack"},
		{"Gemfile", "source 'https://rubygems.org'\nruby '3.3.1'\n", "ruby", "3.3.1", "compatibility", ""},
		{"demo.runtimeconfig.json", `{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.1"},"rollForward":"Minor"}}`, "dotnet", "8.0.1", "compatibility", "Microsoft.NETCore.App rollForward=Minor"},
		{"package.json", `{"volta":{"node":"22.4.1","npm":"10.1.0"}}`, "node", "22.4.1", "selection", ""},
		{".exenv-version", "1.15.7", "elixir", "1.15.7", "selection", ""},
	}
	runtimeTestWrite(t, project, "bin/hermit", "hermit fixture")
	for _, tt := range tests {
		runtimeTestWrite(t, project, tt.file, tt.text)
	}
	runtimeTestWrite(t, project, ".config/other/config.toml", "[tools]\ngo='99'")
	runtimeTestWrite(t, project, ".npmrc", "//registry.example/:_authToken=private-placeholder\n")
	runtimeTestWrite(t, project, "bin/.unrelated-1.0.pkg", "")
	runtimeTestWrite(t, project, ".bun-version", "${BUN_VERSION}")
	runtimeTestWrite(t, project, ".julia-version", "./local/interpreter")
	doc, msg, code := runtimeTestScan(t, root, "--all", "--recursive")
	if code != 0 || len(doc.Runtimes) != len(tests) {
		t.Fatalf("scan code=%d: %s\nruntimes=%+v", code, msg, doc.Runtimes)
	}
	for _, tt := range tests {
		filename := filepath.Join(project, tt.file)
		found := slices.ContainsFunc(doc.Runtimes, func(r model.VersionRequirement) bool {
			return r.Name == tt.runtime && r.Requirement == tt.version && r.Relation == tt.relation && r.Policy == tt.policy &&
				r.Scope == project && r.Evidence.InputPath == filename && r.Evidence.InputDigest == fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(tt.text))) && r.Evidence.Pointer != ""
		})
		if !found {
			t.Errorf("%s lost runtime, policy, scope or evidence: %+v", tt.file, tt)
		}
	}
	direct, msg, code := runtimeTestScan(t, filepath.Join(project, ".config/mise/config.test.toml"))
	if code != 0 || len(direct.Runtimes) != 1 || direct.Runtimes[0].Scope != project {
		t.Fatalf("explicit config: %d %s %+v", code, msg, direct.Runtimes)
	}
}

func TestPnpmGeneratedJSRuntimeLock(t *testing.T) {
	input := filepath.Join("..", "testdata", "fixtures", "pnpm-project-runtimes")
	versions := map[string]string{"node": "24.4.1", "bun": "1.2.15", "deno": "2.3.1"}
	for _, manifest := range []bool{false, true} {
		root := t.TempDir()
		for _, name := range []string{"pnpm-lock.yaml", "package.json"} {
			if name == "package.json" && !manifest {
				continue
			}
			data, err := os.ReadFile(filepath.Join(input, name))
			if err != nil {
				t.Fatal(err)
			}
			runtimeTestWrite(t, root, name, string(data))
		}
		doc, msg, code := runtimeTestScan(t, filepath.Join(root, "pnpm-lock.yaml"))
		expect := 3
		if manifest {
			expect = 6
		}
		if code != 0 || len(doc.Runtimes) != expect || len(doc.Components) != 0 {
			t.Fatalf("manifest=%v code=%d: %s %+v", manifest, code, msg, doc)
		}
		for _, issue := range doc.Coverage.Issues {
			if issue.Code == "unresolved_dependency" || manifest && issue.Code == "manifest_freshness_unverified" {
				t.Fatal(issue)
			}
		}
		for name, want := range versions {
			if !slices.ContainsFunc(doc.Runtimes, func(r model.VersionRequirement) bool {
				return r.Name == name && r.Requirement == want && r.Relation == "resolved" && strings.HasSuffix(r.Evidence.Pointer, "/devDependencies/"+name+"/version")
			}) {
				t.Fatalf("missing lock evidence for %s: %+v", name, doc.Runtimes)
			}
		}
	}
}

func TestRuntimeRecordsInIndependentLocks(t *testing.T) {
	for _, tt := range []struct{ file, contents, name, version, relation string }{
		{"Gemfile.next.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.0)\n\nDEPENDENCIES\n  rack\n\nRUBY VERSION\n   ruby 3.3.5p100\n\nBUNDLED WITH\n   2.5.0\n", "ruby", "3.3.5p100", "recorded"},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"engines":{"node":">=20"}},"node_modules/demo":{"version":"1.0.0","engines":{"node":"99"}}}}`, "node", ">=20", "compatibility"},
		{"uv.lock", "version=1\nrequires-python='>=3.12'\n[[package]]\nname='demo'\nversion='1'", "python", ">=3.12", "compatibility"},
		{"pylock.test.toml", "lock-version='1.0'\nrequires-python='>=3.10'\npackages=[]", "python", ">=3.10", "compatibility"},
		{"poetry.lock", "[metadata]\nlock-version='2.1'\npython-versions='^3.11'", "python", "^3.11", "compatibility"},
		{"Pipfile.lock", `{"_meta":{"pipfile-spec":6,"requires":{"python_full_version":"3.11.0"}},"default":{}}`, "python", "3.11.0", "selection"},
		{"pdm.lock", "[metadata]\nlock_version='4.5.1'\n[[metadata.targets]]\nrequires_python='>=3.12'\n[[package]]\nname='demo'\nversion='1'", "python", ">=3.12", "compatibility"},
		{"pubspec.lock", "packages: {}\nsdks:\n  dart: '>=3.1.0 <4.0.0'\n", "dart", ">=3.1.0 <4.0.0", "compatibility"},
		{"composer.lock", `{"platform":[],"platform-dev":{"php":"^8.1"},"packages":[]}`, "php", "^8.1", "compatibility"},
		{"renv.lock", `{"R":{"Version":"4.5.1"},"Packages":{}}`, "r", "4.5.1", "recorded"},
		{"Manifest-v1.10.toml", "manifest_format='2.0'\njulia_version='1.10.3'\n[deps]\n", "julia", "1.10.3", "recorded"},
	} {
		t.Run(tt.file, func(t *testing.T) {
			root := t.TempDir()
			runtimeTestWrite(t, root, tt.file, tt.contents)
			doc, msg, code := runtimeTestScan(t, filepath.Join(root, tt.file))
			if code != 0 || len(doc.Runtimes) != 1 {
				t.Fatalf("code=%d %s %+v", code, msg, doc.Runtimes)
			}
			r := doc.Runtimes[0]
			if r.Name != tt.name || r.Requirement != tt.version || r.Relation != tt.relation || r.Scope != root || r.Evidence.InputDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(tt.contents))) {
				t.Fatal(r)
			}
		})
	}
}

func TestScriptAndWorkflowRuntimeScopes(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "scripts/build.py", "# /// script\n# requires-python = '>=3.12'\n# dependencies = []\n# ///\nraise Exception('never execute')\n")
	runtimeTestWrite(t, root, "library.py", "version = '3.7'\n")
	runtimeTestWrite(t, root, ".github/workflows/build.yml", `name: CI
on: [push]
jobs:
  unit:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node: ['20.18.0', '22.4.1', 'lts/*']
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: ${{ matrix.node }}
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ inputs.python }}
      - uses: actions/setup-node@v4
        with:
          node-version: |
            ${{
              inputs.node || '22'
            }}
      - uses: unrelated/setup-node@v4
        with:
          node-version: '1'
      - uses: erlef/setup-beam@v1
        with:
          otp-version: '27.2'
          elixir-version: '1.17'
`)
	doc, msg, code := runtimeTestScan(t, root, "--all", "--recursive")
	if code != 0 || len(doc.Runtimes) != 6 || !slices.ContainsFunc(doc.Runtimes, func(r model.VersionRequirement) bool { return r.Requirement == "lts/*" }) {
		t.Fatalf("code=%d %s %+v", code, msg, doc.Runtimes)
	}
	for _, r := range doc.Runtimes {
		switch r.Name {
		case "python":
			if r.Scope != filepath.Join(root, "scripts", "build.py") || r.Requirement != ">=3.12" {
				t.Fatal(r)
			}
		case "node", "erlang", "elixir":
			if r.Scope != filepath.Join(root, ".github", "workflows", "build.yml") || r.Policy != "ci-job=unit" || r.Evidence.Method != "workflow-analysis" || r.Evidence.Line == 0 {
				t.Fatal(r)
			}
		default:
			t.Fatal(r)
		}
	}
}

func TestMavenJDKRequirements(t *testing.T) {
	root := t.TempDir()
	pom := `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>app</artifactId><version>1</version>
<properties><checks.skip>false</checks.skip><build.jdk>21</build.jdk><maven.compiler.release>8</maven.compiler.release></properties>
<build><plugins>
<plugin><artifactId>maven-compiler-plugin</artifactId><configuration><jdkToolchain><version>${build.jdk}</version></jdkToolchain></configuration></plugin>
<plugin><artifactId>maven-enforcer-plugin</artifactId><executions><execution><goals><goal>enforce</goal></goals><configuration><skip>${checks.skip}</skip><rules><requireJavaVersion><version>[17,)</version></requireJavaVersion></rules></configuration></execution></executions></plugin>
</plugins><pluginManagement><plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><jdkToolchain><version>99</version></jdkToolchain></configuration></plugin></plugins></pluginManagement></build></project>`
	runtimeTestWrite(t, root, "pom.xml", pom)
	doc, msg, code := runtimeTestScan(t, filepath.Join(root, "pom.xml"))
	if code != 0 || len(doc.Runtimes) != 2 || doc.Runtimes[0].Requirement != "21" || doc.Runtimes[1].Requirement != "[17,)" {
		t.Fatalf("%d %s %+v", code, msg, doc.Runtimes)
	}
}

func TestVersionEvidenceDoesNotTurnPackagesIntoRuntimes(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "pnpm-lock.yaml", `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      node: {specifier: 22.0.0, version: 22.0.0}
snapshots:
  node@22.0.0: {}
packages:
  node@22.0.0: {}
`)
	doc, msg, code := runtimeTestScan(t, root)
	if code != 0 || len(doc.Runtimes) != 0 || len(doc.Components) != 1 || doc.Components[0].Name != "node" {
		t.Fatalf("ordinary npm package: %d %s %+v", code, msg, doc)
	}
	runtimeTestWrite(t, root, "Gemfile.lock", "GEM\n  specs:\n\nDEPENDENCIES\n\nRUBY VERSION\n   ruby 2.5.7p170 (jruby 9.2.9.0)\n")
	doc, msg, code = runtimeTestScan(t, filepath.Join(root, "Gemfile.lock"))
	if code != 0 || len(doc.Runtimes) != 2 || doc.Runtimes[0].Requirement != "2.5.7p170" || doc.Runtimes[1].Name != "jruby" || doc.Runtimes[1].Requirement != "9.2.9.0" {
		t.Fatalf("Bundler engine: %d %s %+v", code, msg, doc.Runtimes)
	}
}

func TestFlavorAndSnapshotRuntimeEvidence(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, "stack.yaml", "snapshot:\n  url: https://example.test/snapshot.yaml\n  size: 250\n")
	runtimeTestWrite(t, root, ".fvmrc", `{"flutter":"3.19.0","flavors":{"develop":"beta"}}`)
	doc, msg, code := runtimeTestScan(t, root)
	if code != 0 || len(doc.Runtimes) != 2 || doc.Runtimes[0].Requirement != "3.19.0" || doc.Runtimes[1].Policy != "flavor=develop" || doc.Runtimes[1].Requirement != "beta" {
		t.Fatalf("%d %s %+v", code, msg, doc)
	}
	for _, issue := range doc.Coverage.Issues {
		if issue.Code == "runtime_declaration_invalid" {
			t.Fatal(issue)
		}
	}
}

func TestProjectRuntimeConfigSyntax(t *testing.T) {
	root := t.TempDir()
	runtimeTestWrite(t, root, ".npmrc", "use-node-version=\"22.4.1\"\nnode-version='20'\n")
	runtimeTestWrite(t, root, "setup.cfg", "[options]\npython_requires =\n    >=3.9,\n    <4\nother = true\n")
	runtimeTestWrite(t, root, "Gemfile", `ruby('3.1.4', engine_version: "9.4.5.0", engine: 'jruby')`)
	doc, msg, code := runtimeTestScan(t, root, "--all")
	got := map[string]bool{}
	for _, r := range doc.Runtimes {
		got[r.Name+" "+r.Requirement] = true
	}
	if code != 0 || len(doc.Runtimes) != 5 || !got["python >=3.9, <4"] || !got["node 22.4.1"] || !got["node 20"] || !got["ruby 3.1.4"] || !got["jruby 9.4.5.0"] {
		t.Fatalf("%d %s %+v", code, msg, doc.Runtimes)
	}
	runtimeTestWrite(t, root, "setup.cfg", "[DEFAULT]\nmin_python = >=3.10\n[options]\npython_requires = %(min_python)s\n")
	doc, msg, code = runtimeTestScan(t, root, "--all")
	if code != 0 || slices.ContainsFunc(doc.Runtimes, func(r model.VersionRequirement) bool { return r.Name == "python" }) {
		t.Fatalf("%d %s %+v", code, msg, doc.Runtimes)
	}
	runtimeTestWrite(t, root, ".config/mise/mise.toml", "[tools]\ngo = '1.25.0'\n")
	doc, msg, code = runtimeTestScan(t, filepath.Join(root, ".config", "mise")+string(filepath.Separator), "--all", "--recursive")
	if code != 0 || len(doc.Runtimes) != 1 || doc.Runtimes[0].Name != "go" {
		t.Fatalf("%d %s %+v", code, msg, doc.Runtimes)
	}
}
