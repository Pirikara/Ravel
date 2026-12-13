package vuln

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestVersionSpecificUpstreamDiscovery(t *testing.T) {
	for _, tc := range []struct{ purl, body, want string }{
		{"pkg:cargo/clock", `{"versionKey":{"system":"CARGO","name":"clock","version":"1.2.3"},"relatedProjects":[{"relationType":"ISSUE_TRACKER","projectKey":{"id":"github.com/wrong/bugs"}},{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/clock"}}]}`, "acme/clock"},
		{"pkg:nuget/Clock", `{"versionKey":{"system":"NUGET","name":"clock","version":"2.0.0"},"relatedProjects":[{"relationType":"SOURCE_REPO","projectKey":{"id":"github.com/acme/wrong"}}]}`, ""},
		{"pkg:hex/clock", `{"name":"clock","meta":{"links":{"GitHub":"https://github.com/acme/clock"}},"releases":[{"version":"1.2.3"}]}`, "acme/clock"},
		{"pkg:pub/clock", `{"version":"1.2.3","pubspec":{"name":"clock","version":"1.2.3","repository":"https://github.com/acme/clock"}}`, "acme/clock"},
		{"pkg:composer/acme/clock", `{"package":{"name":"acme/clock","versions":{"v1.2.3":{"name":"acme/clock","version":"v1.2.3","source":{"url":"https://github.com/acme/clock"}}}}}`, "acme/clock"},
		{"pkg:cocoapods/Clock", `{"name":"Clock","version":"1.2.3","source":{"git":"https://github.com/acme/clock.git"}}`, "acme/clock"},
		{"pkg:hackage/clock", "name: clock\nversion: 1.2.3\nsource-repository head\n  location: https://github.com/acme/clock.git\n", "acme/clock"},
		{"pkg:cran/clock", "Package: clock\nVersion: 1.2.3\nURL: https://github.com/acme/clock\n", "acme/clock"},
		{"pkg:julia/Clock?uuid=abc", "name = \"Clock\"\nuuid = \"different\"\nrepo = \"https://github.com/acme/clock\"\n", ""},
	} {
		c := model.Component{Kind: "package", PURL: tc.purl, Version: "1.2.3"}
		occ := occurrence{Component: c, Key: componentKey(c)}
		endpoint, v := projectEndpoint(occ)
		if endpoint == "" {
			t.Fatal(tc.purl)
		}
		client := &http.Client{Transport: osvTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != endpoint || r.Header.Get("Authorization") != "" {
				return nil, fmt.Errorf("unexpected request")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewBufferString(tc.body))}, nil
		})}
		ds, err := versionProjects(context.Background(), client, occ, endpoint, v)
		if err != nil {
			t.Fatal(tc.purl, err)
		}
		if tc.want == "" {
			if len(ds) != 0 {
				t.Fatal(tc.purl, ds)
			}
			continue
		}
		if len(ds) != 1 || repoName(ds[0].SafeURL) != tc.want || ds[0].Evidence.InputDigest != digest([]byte(tc.body)) {
			t.Fatal(tc.purl, ds)
		}
	}
}

func TestComposerReleaseRequiresRegistryAndCheckoutAgreement(t *testing.T) {
	const revision = "0123456789abcdef0123456789abcdef01234567"
	const repo = "acme/clock"
	c := model.Component{ID: "pkg", Name: repo, Version: "v1.2.3", Kind: "package", PURL: "pkg:composer/acme/clock@v1.2.3?download_url=https%3A%2F%2Fapi.github.com%2Frepos%2Facme%2Fclock%2Fzipball%2F" + revision}
	doc := model.Document{Components: []model.Component{c}, Origins: []model.Origin{
		{Occurrence: c.ID, Kind: "vcs", SafeURL: "https://github.com/" + repo, Revision: revision, Status: "declared"},
		{Occurrence: c.ID, Kind: "download_url", SafeURL: "https://api.github.com/repos/" + repo + "/zipball/" + revision, Status: "declared"},
	}}
	for _, tc := range []struct {
		rev, archive string
		eligible     bool
	}{{revision, doc.Origins[1].SafeURL, true}, {"wrong", doc.Origins[1].SafeURL, false}, {revision, "https://example.org/fork.zip", false}} {
		doc.Origins[1].SafeURL = tc.archive
		ds := recordedRepositories(doc)
		occs, err := inventory(doc, ds)
		if err != nil {
			t.Fatal(err)
		}
		c := occs[0]
		endpoint, v := projectEndpoint(c)
		body := fmt.Sprintf(`{"package":{"name":"acme/clock","versions":{"v1.2.3":{"name":"acme/clock","version":"v1.2.3","source":{"url":"https://github.com/acme/clock","reference":%q}}}}}`, tc.rev)
		client := &http.Client{Transport: osvTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewBufferString(body))}, nil
		})}
		confirmed, err := versionProjects(context.Background(), client, c, endpoint, v)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range confirmed {
			d.Occurrence = c.ID
			ds = append(ds, d)
		}
		occs, err = inventory(doc, ds)
		if err != nil {
			t.Fatal(err)
		}
		q, ok := osvCoordinate(occs[0])
		if eligible := ok && q.Package.Ecosystem == "Packagist" && q.Version == "1.2.3"; eligible != tc.eligible {
			t.Errorf("case %+v: query %+v", tc, q)
		}
	}
}
