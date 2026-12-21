package common

import (
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestSourceQualifiedPURLs(t *testing.T) {
	for _, tc := range []struct{ name, manager, packageName, version, platform, initial, kind, source, vcs, revision, want string }{
		{"private-pypi", "uv", "Acme.Pkg", "1.2+cpu", "", "", "declared_registry", "https://pypi.example.test/simple", "", "", "pkg:pypi/acme-pkg@1.2%2Bcpu?repository_url=https:%2F%2Fpypi.example.test%2Fsimple"},
		{"private-npm-archive", "npm", "@acme/demo", "1.0.0", "", "", "download_url", "https://registry.example.test/npm/@acme/demo/-/demo-1.0.0.tgz", "", "", "pkg:npm/%40acme/demo@1.0.0?download_url=https:%2F%2Fregistry.example.test%2Fnpm%2F%40acme%2Fdemo%2F-%2Fdemo-1.0.0.tgz"},
		{"private-gem-platform", "bundler", "native", "1.2.3", "aarch64-linux", "", "declared_registry", "https://gems.example.test/ruby", "", "", "pkg:gem/native@1.2.3?platform=aarch64-linux&repository_url=https:%2F%2Fgems.example.test%2Fruby"},
		{"private-nuget", "nuget", "Acme.Core", "1.2.3", "", "pkg:nuget/Acme.Core@1.2.3", "declared_registry", "https://nuget.example.test/v3/index.json", "", "", "pkg:nuget/Acme.Core@1.2.3?repository_url=https:%2F%2Fnuget.example.test%2Fv3%2Findex.json"},
		{"private-composer", "composer", "Acme/Demo", "1.2.3", "", "", "download_url", "https://repo.example.test/demo.zip", "", "", "pkg:composer/acme/demo@1.2.3?download_url=https:%2F%2Frepo.example.test%2Fdemo.zip"},
		{"private-maven-classifier", "gradle", "org.example:demo", "1.2.3", "", "pkg:maven/org.example/demo@1.2.3?classifier=sources", "declared_registry", "https://maven.example.test/releases", "", "", "pkg:maven/org.example/demo@1.2.3?classifier=sources&repository_url=https:%2F%2Fmaven.example.test%2Freleases"},
		{"cargo-git", "cargo", "demo", "1.2.3", "", "", "vcs", "https://git.example.test/org/demo.git", "git", "abcdef1234567", "pkg:cargo/demo@1.2.3?vcs_url=git%2Bhttps:%2F%2Fgit.example.test%2Forg%2Fdemo.git%40abcdef1234567"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := NewDocument("lock", "test", tc.manager, nil)
			doc.Components = []model.Component{{ID: "p", Kind: "package", Name: tc.packageName, Version: tc.version, Platform: tc.platform, PURL: tc.initial, Hashes: []model.Hash{{Alg: "SHA-256", Content: "observed"}}}}
			doc.Origins = []model.Origin{{Occurrence: "p", Kind: tc.kind, SafeURL: tc.source, VCSType: tc.vcs, Revision: tc.revision, Status: "declared"}}
			Finalize(&doc)
			if c := doc.Components[0]; c.PURL != tc.want || c.PURLBasis != "source_qualified" || c.Name != tc.packageName || c.Version != tc.version || len(c.Hashes) != 1 || c.Hashes[0].Content != "observed" {
				t.Fatalf("qualified identity: %#v", c)
			}
			Finalize(&doc)
			if doc.Components[0].PURL != tc.want {
				t.Fatalf("normalization is not idempotent: %s", doc.Components[0].PURL)
			}
		})
	}
}

func TestGoPURLSourceQualificationPreservesCase(t *testing.T) {
	doc := NewDocument("go.mod", "test", "go", nil)
	doc.Components = []model.Component{{ID: "p", Kind: "package", Name: "example.com/Acme/Library", Version: "v1.0.0", PURL: GoModulePURL("example.com/Acme/Library", "v1.0.0")}}
	doc.Origins = []model.Origin{{Occurrence: "p", Kind: "download_url", SafeURL: "https://mirror.example.test/library.zip", Status: "declared"}}
	Finalize(&doc)
	want := "pkg:golang/example.com/Acme/Library@v1.0.0?download_url=https:%2F%2Fmirror.example.test%2Flibrary.zip"
	if doc.Components[0].PURL != want {
		t.Fatal("source qualification changed module case", doc.Components[0])
	}
	Finalize(&doc)
	if doc.Components[0].PURL != want {
		t.Fatal("repeated qualification changed module case", doc.Components[0])
	}
}

func TestNpmArtifactSourceContext(t *testing.T) {
	const location = "https://registry.example.test/api/npm/parse-tokens/-/parse-tokens-1.2.3.tgz"
	origin := model.Origin{Kind: "download_url", SafeURL: location}
	component := model.Component{Name: "compat", Version: "1.2.3", Context: "alias-of:parse-tokens", Evidence: []model.Evidence{{Collector: "yarn-classic"}}}
	if got := CleanOriginURL(origin, component); got != location {
		t.Fatal("alias lost its recorded physical distribution location", got)
	}
	component.Context = ""
	if got := CleanOriginURL(origin, component); got != "" {
		t.Fatal("artifact name did not match the component", got)
	}
	component.Name, component.Evidence = "parse-tokens", nil
	component.PURL = "pkg:pypi/parse-tokens@1.2.3"
	if got := CleanOriginURL(origin, component); got != "" {
		t.Fatal("npm artifact context applied to another ecosystem", got)
	}
}

func TestDefaultUnknownAndAmbiguousPURLSources(t *testing.T) {
	for _, tc := range []struct {
		name    string
		origins []model.Origin
		want    string
	}{
		{"unknown", nil, "pkg:pypi/demo@1.0"},
		{"public", []model.Origin{{Kind: "declared_registry", SafeURL: "https://pypi.org/simple"}}, "pkg:pypi/demo@1.0"},
		{"ambiguous", []model.Origin{{Kind: "declared_registry", SafeURL: "https://one.example.test/simple"}, {Kind: "declared_registry", SafeURL: "https://two.example.test/simple"}}, "pkg:generic/pypi/demo@1.0"},
		{"local", []model.Origin{{Kind: "local"}}, "pkg:generic/pypi/demo@1.0"},
		{"unsupported-vcs", []model.Origin{{Kind: "vcs", VCSType: "unknown", SafeURL: "https://code.example.test/demo"}}, "pkg:generic/pypi/demo@1.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := NewDocument("metadata", "test", "python-installed", nil)
			doc.Components = []model.Component{{ID: "p", Kind: "package", Name: "demo", Version: "1.0", PURL: "pkg:pypi/demo@1.0", PURLBasis: "ecosystem_inferred"}}
			doc.Origins = tc.origins
			for i := range doc.Origins {
				doc.Origins[i].Occurrence = "p"
			}
			Finalize(&doc)
			Finalize(&doc)
			if doc.Components[0].PURL != tc.want {
				t.Fatalf("source distinction: %#v", doc.Components[0])
			}
		})
	}
}

func TestVCSLocationPreservesToolCommitAndSubdirectory(t *testing.T) {
	o := model.Origin{Kind: "vcs", VCSType: "hg", SafeURL: "https://user:secret@hg.example.test/project?token=hidden", Revision: "abcdef1234567", Target: "subdirectory=packages/demo"}
	if got := VCSLocation(o); got != "hg+https://hg.example.test/project@abcdef1234567#packages/demo" {
		t.Fatal(got)
	}
	o.Revision = "bad?token=secret"
	if VCSLocation(o) != "" {
		t.Fatal("unsafe revision became URL syntax")
	}
}

func TestAmbiguousSourceRetainsVariant(t *testing.T) {
	doc := NewDocument("lock", "test", "bundler", nil)
	doc.Components = []model.Component{{ID: "p", Kind: "package", Name: "native", Version: "1.0", PURL: "pkg:gem/native@1.0?platform=aarch64-linux&repository_url=https:%2F%2Fold.example.test"}}
	doc.Origins = []model.Origin{{Occurrence: "p", Kind: "declared_registry", SafeURL: "https://one.example.test"}, {Occurrence: "p", Kind: "declared_registry", SafeURL: "https://two.example.test"}}
	Finalize(&doc)
	Finalize(&doc)
	if c := doc.Components[0]; c.PURL != "pkg:generic/gem/native@1.0?platform=aarch64-linux" || c.PURLBasis != "source_ambiguous" || len(doc.Coverage.Issues) != 1 || doc.Coverage.OriginState != "partial" {
		t.Fatalf("variant or ambiguity lost: %#v", doc)
	}
}

func TestPinnedGitCoordinates(t *testing.T) {
	const rev = "0123456789abcdef0123456789abcdef01234567"
	const location = "vcs_url=git%2Bhttps:%2F%2Fcode.example.test%2Fteam%2Frepo.git%40" + rev
	const uuid = "22222222-2222-4222-8222-222222222222"
	for _, tc := range []struct {
		manager, name, version, context, want string
	}{
		{"cocoapods", "Pod/Kit", "1.2", "", "pkg:cocoapods/Pod@1.2?" + location + "#Kit"},
		{"julia", "Demo", "1.2", "uuid=" + uuid, "pkg:julia/Demo@1.2?uuid=" + uuid + "&" + location},
		{"shards", "demo", "", "", "pkg:generic/shards/demo?" + location},
		{"renv", "Demo", "1.2", "", "pkg:generic/r/Demo@1.2?" + location},
	} {
		t.Run(tc.manager, func(t *testing.T) {
			scan := func(origins ...model.Origin) model.Component {
				doc := NewDocument("lock", "test", tc.manager, nil)
				doc.Components = []model.Component{{ID: "p", Kind: "package", Name: tc.name, Version: tc.version, Context: tc.context}}
				doc.Origins = origins
				Finalize(&doc)
				Finalize(&doc)
				return doc.Components[0]
			}
			git := model.Origin{Occurrence: "p", Kind: "vcs", VCSType: "git", SafeURL: "https://code.example.test/team/repo.git", Revision: rev, Status: "declared"}
			if got := scan(git); got.PURL != tc.want || got.PURLBasis != "source_qualified" || got.Version != tc.version {
				t.Fatalf("pinned Git identity: %+v", got)
			}
			if got := scan(git, model.Origin{Occurrence: "p", Kind: "local"}); got.PURL != "" {
				t.Fatalf("conflicting sources: %s", got.PURL)
			}
			for _, revision := range []string{"", "main", rev[:12]} {
				git.Revision = revision
				if got := scan(git); got.PURL != "" {
					t.Fatalf("unconfirmed revision %q: %s", revision, got.PURL)
				}
			}
		})
	}
}
