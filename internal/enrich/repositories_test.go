package enrich

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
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
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: id, Kind: "declared_registry", SafeURL: "https://cloud.r-project.org"})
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
		if r.URL.String() != "https://api.deps.dev/v3/systems/MAVEN/packages/org.example:leaf/versions/P-build-123" {
			t.Errorf("unexpected URL %s", r.URL)
		}
		body := `{"versionKey":{"system":"MAVEN","name":"org.example:leaf","version":"P-build-123"},"relatedProjects":[{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/leaf"}}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	doc := model.Document{}
	for _, v := range []string{"P-build-123", "LATEST", "RELEASE", "P-SNAPSHOT", "[1,2)", "${revision}"} {
		doc.Components = append(doc.Components, model.Component{ID: v, Kind: "package", Name: "org.example:leaf", Version: v, Evidence: []model.Evidence{{Collector: "maven-tree"}}})
	}
	got, err := Repositories(t.Context(), doc, "maven", Options{Client: client, MaxRequests: 10})
	if err != nil || calls.Load() != 1 || len(got.Development) != 1 || got.Development[0].Occurrence != "P-build-123" {
		t.Fatalf("named Maven release: %v %+v", err, got.Development)
	}
}
