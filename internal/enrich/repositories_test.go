package enrich

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/upstream"
)

func TestRepositoriesEligibility(t *testing.T) {
	doc := model.Document{}
	for _, id := range []string{"preserve", "private", "local", "vcs", "replaced", "ambiguous", "different", "qualified", "url", "go"} {
		c := model.Component{Kind: "package", ID: id, Name: "leaf", Version: "1.0.0", PURL: "pkg:cargo/leaf@1.0.0"}
		switch id {
		case "preserve":
			doc.Development = []model.Development{{Occurrence: id, Status: "declared", SafeURL: "https://github.com/declared/leaf"}}
		case "ambiguous":
			c.PURLBasis = "source_ambiguous"
		case "different":
			c.PURL = "pkg:cargo/leaf@2.0.0"
		case "qualified":
			c.PURL += "?repository_url=https%3A%2F%2Findex.crates.io"
		case "url":
			c.PURL += "?download_url=https%3A%2F%2Fexample.org%2Fleaf"
		case "go":
			c.Name = "github.com/acme/leaf/v2"
			c.Version = "v2.1.0"
			c.PURL = "pkg:golang/github.com/acme/leaf/v2@v2.1.0"
			c.Evidence = []model.Evidence{{Collector: "go-manifest", InputPath: "go.mod"}}
		default:
			kind := map[string]string{"private": "declared_registry", "replaced": "module_replacement", "local": "local", "vcs": "vcs"}[id]
			doc.Origins = append(doc.Origins, model.Origin{Kind: kind, Occurrence: id, SafeURL: "https://private.example/leaf"})
		}
		doc.Components = append(doc.Components, c)
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request %s", r.URL)
		return nil, context.Canceled
	})}
	got, err := Repositories(t.Context(), doc, "all", Options{Client: client, MaxRequests: 10})
	if err != nil || len(got.Development) != 2 || got.Development[0] != doc.Development[0] || got.Development[1].SafeURL != "https://github.com/acme/leaf" || got.Development[1].Status != "inferred_from_module_path" || got.Development[1].Evidence.InputPath != "go.mod" {
		t.Fatalf("eligibility %v %+v", err, got.Development)
	}
}

func TestRepositoriesRequestBudget(t *testing.T) {
	for _, tc := range []struct {
		body, issue string
		want        int
	}{
		{"Package: leaf\nVersion: 1.2.3\nURL: https://github.com/acme/leaf\n", "", 2},
		{"Package: leaf\nVersion: 1.2.4\nURL: https://github.com/acme/leaf\n", "registry_metadata_request_limit", 0},
		{"Package: leaf\nVersion: 1.2.3\nURL: https://example.org/home\n", "development_source_unavailable", 0},
	} {
		var calls atomic.Int32
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			if r.URL.String() != "https://cran.r-project.org/web/packages/leaf/DESCRIPTION" {
				t.Errorf("unexpected URL %s", r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		doc := model.Document{}
		for _, id := range []string{"a", "b"} {
			doc.Components = append(doc.Components, model.Component{ID: id, Name: "leaf", Version: "1.2.3", Kind: "package", PURL: "pkg:cran/leaf@1.2.3?repository_url=https:%2F%2Fcloud.r-project.org"})
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: id, Kind: "declared_registry", Status: "declared", SafeURL: "https://cloud.r-project.org"})
		}
		got, err := Repositories(t.Context(), doc, "cran", Options{Client: client, MaxRequests: 1})
		if err != nil || calls.Load() != 1 || len(got.Development) != tc.want || len(got.Coverage.Issues) != 2-tc.want {
			t.Fatalf("deduplication or cap: %v %+v %+v", err, got.Development, got.Coverage.Issues)
		}
		for i, d := range got.Development {
			if d.Occurrence != doc.Components[i].ID {
				t.Errorf("occurrence %s", d.Occurrence)
			}
		}
		for i, issue := range got.Coverage.Issues {
			if issue.Scope != doc.Components[i].ID || issue.Code != tc.issue {
				t.Errorf("unexpected issue %+v", issue)
			}
		}
	}
}

func TestRepositoriesDoNotOverrideArtifactMismatch(t *testing.T) {
	doc := npmTestDocument("npm-lock")
	var count int
	body := `{"name":"is-number","version":"7.0.0","dist":{"tarball":"https://registry.npmjs.org/other.tgz"},"repository":"https://github.com/acme/other"}`
	got, err := Repositories(t.Context(), doc, "all", Options{Client: npmClient(t, body, 200, &count), MaxRequests: 2})
	if err != nil || count != 1 || len(got.Development) != 0 || len(got.Coverage.Issues) != 1 || got.Coverage.Issues[0].Scope != "npm:one" {
		t.Fatalf("mismatch was not retained: %v %+v", err, got)
	}
}

func TestMavenTreeNamedReleases(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.String() != "https://repo.maven.apache.org/maven2/org/example/leaf/P-build-123/leaf-P-build-123.pom" {
			t.Errorf("unexpected URL %s", r.URL)
		}
		body := `<project><groupId>org.example</groupId><artifactId>leaf</artifactId><version>P-build-123</version><scm><url>https://github.com/acme/leaf</url></scm></project>`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	doc := model.Document{}
	for _, v := range []string{"P-build-123", "LATEST", "RELEASE", "P-SNAPSHOT", "[1,2)", "${revision}"} {
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: v, Kind: "declared_registry", Status: "declared", SafeURL: "https://repo.maven.apache.org/maven2"})
		doc.Components = append(doc.Components, model.Component{ID: v, Kind: "package", Name: "org.example:leaf", Version: v, Evidence: []model.Evidence{{Collector: "maven-tree"}}})
	}
	got, err := Repositories(t.Context(), doc, "maven", Options{Client: client, MaxRequests: 10})
	if err != nil || calls.Load() != 1 || len(got.Development) != 1 || got.Development[0].Occurrence != "P-build-123" {
		t.Fatalf("named Maven release: %v %+v", err, got.Development)
	}
}

func TestMavenParentRepositoryEvidence(t *testing.T) {
	const base = "https://repo.maven.apache.org/maven2"
	const root = base + "/org/example/"
	const child = root + "leaf/1.2.3/leaf-1.2.3.pom"
	const parent = root + "parent/1.2.3/parent-1.2.3.pom"
	const bom = root + "bom/1.2.3/bom-1.2.3.pom"
	const leafPOM = `<project><artifactId>leaf</artifactId><parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>1.2.3</version></parent></project>`
	const parentPOM = `<project><artifactId>parent</artifactId><parent><groupId>org.example</groupId><artifactId>bom</artifactId><version>1.2.3</version></parent></project>`
	const bomPOM = `<project><groupId>org.example</groupId><artifactId>bom</artifactId><version>1.2.3</version><scm><connection>scm:git:https://github.com/acme/repo.git</connection></scm></project>`
	for _, tc := range []struct {
		name, second string
		limit, calls int
		issue        string
	}{
		{"two levels", parentPOM, 3, 3, ""},
		{"budget", parentPOM, 2, 2, "registry_metadata_request_limit"},
		{"cycle", strings.Replace(parentPOM, ">bom<", ">leaf<", 1), 4, 2, "development_source_unavailable"},
		{"different group", `<project><groupId>org.example</groupId><artifactId>parent</artifactId><parent><groupId>org.other</groupId><artifactId>bom</artifactId><version>1.2.3</version></parent></project>`, 4, 2, "development_source_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := map[string]string{child: leafPOM, parent: tc.second, bom: bomPOM}
			var count atomic.Int32
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				count.Add(1)
				body, ok := responses[r.URL.String()]
				if !ok {
					t.Errorf("unexpected URL %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			doc := model.Document{
				Components: []model.Component{{ID: "a", Kind: "package", Name: "org.example:leaf", Version: "1.2.3", PURL: "pkg:maven/org.example/leaf@1.2.3"}},
				Origins:    []model.Origin{{Occurrence: "a", Kind: "declared_registry", Status: "declared", SafeURL: base}},
			}
			got, err := Repositories(t.Context(), doc, "all", Options{Client: client, MaxRequests: tc.limit})
			if err != nil || int(count.Load()) != tc.calls {
				t.Fatalf("calls %d, err %v", count.Load(), err)
			}
			if tc.issue != "" {
				if len(got.Development) != 0 || len(got.Coverage.Issues) != 1 || got.Coverage.Issues[0].Code != tc.issue {
					t.Fatalf("unexpected result %+v %+v", got.Development, got.Coverage.Issues)
				}
				return
			}
			if len(got.Development) != 1 || got.Development[0].Evidence.InputPath != bom || got.Development[0].Evidence.Method != "maven-parent-scm" || got.Development[0].SafeURL != "https://github.com/acme/repo" || got.Development[0].Status != "registry_metadata_candidate" {
				t.Fatalf("unexpected evidence %+v", got.Development)
			}
		})
	}
}

func TestNoImplicitPublicDisclosure(t *testing.T) {
	doc := model.Document{}
	for _, id := range []string{"scoped", "inferred", "private", "local", "conflicting"} {
		c := model.Component{ID: id, Kind: "package", Name: "leaf", Version: "1.0.0", PURL: "pkg:npm/leaf@1.0.0"}
		o := model.Origin{Occurrence: id, Kind: "declared_registry", Status: "declared", SafeURL: "https://registry.npmjs.org"}
		switch id {
		case "scoped":
			c.Name = "@example/leaf"
			c.PURL = "pkg:npm/%40example/leaf@1.0.0"
		case "inferred":
			o.Status = "inferred"
		case "private":
			o.SafeURL = "https://npm.pkg.github.com"
		case "local", "conflicting":
			other := model.Origin{Occurrence: id, Kind: "download_url", Status: "declared", SafeURL: "https://npm.pkg.github.com/leaf"}
			if id == "local" {
				other.Kind = "local"
			}
			doc.Origins = append(doc.Origins, other)
		}
		doc.Components = append(doc.Components, c)
		doc.Origins = append(doc.Origins, o)
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected disclosure %s", r.URL)
		return nil, context.Canceled
	})}
	if _, err := Repositories(t.Context(), doc, "all", Options{Client: client, MaxRequests: 10}); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryInferencePerOccurrence(t *testing.T) {
	for _, tc := range []struct {
		origin string
		want   int
	}{
		{"https://api.nuget.org/v3/index.json", 2},
		{"https://nuget.pkg.github.com/team/index.json", 0},
	} {
		doc := model.Document{Origins: []model.Origin{{Occurrence: "known", Kind: "declared_registry", Status: "declared", SafeURL: tc.origin}}}
		for _, id := range []string{"unknown", "known"} {
			doc.Components = append(doc.Components, model.Component{ID: id, Name: "Leaf", Kind: "package", PURL: "pkg:nuget/Leaf@1.2.3", Version: "1.2.3"})
		}
		var count atomic.Int32
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			count.Add(1)
			if r.URL.String() != "https://api.nuget.org/v3-flatcontainer/leaf/1.2.3/leaf.nuspec" {
				t.Errorf("unexpected URL %s", r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`<package><metadata><id>Leaf</id><version>1.2.3</version><repository url="https://github.com/acme/leaf"/></metadata></package>`))}, nil
		})}
		got, err := Repositories(t.Context(), doc, "nuget", Options{Client: client, MaxRequests: 1})
		if err != nil || len(got.Development) != tc.want || int(count.Load()) != tc.want/2 || len(got.Origins) != 1 {
			t.Fatalf("unexpected response %v %v requests %d", err, got.Development, count.Load())
		}
		if tc.want == 2 && (got.Development[0].Status != "inferred_from_default_registry" || got.Development[1].Status != "registry_metadata_candidate") {
			t.Errorf("merged evidence %+v", got.Development)
		}
	}
}

func TestExhaustedBudgetClassifiedByMetadataReaders(t *testing.T) {
	for _, eco := range []string{"npm", "pypi", "gem"} {
		q := query{url: "https://packages.example", key: upstream.Coordinate{Ecosystem: eco, Name: "leaf"}, version: "1.2.3", platform: "ruby"}
		client := &http.Client{Transport: &requestBudget{}}
		_, issue, err := q.lookup(t.Context(), Options{Client: client})
		if err != nil || issue != "registry_metadata_request_limit" {
			t.Errorf("%s: got %q, %v", eco, issue, err)
		}
	}
}
