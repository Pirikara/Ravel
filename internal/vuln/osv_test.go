package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

type osvTransport func(*http.Request) (*http.Response, error)

func (f osvTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOSVCachePaginationAndFailedRefresh(t *testing.T) {
	const id = "GHSA-c2qf-rxjj-qqgw"
	const live = `{"id":"GHSA-c2qf-rxjj-qqgw","modified":"2024-01-01T00:00:00Z","aliases":["CVE-2022-25883"],"affected":[{"package":{"ecosystem":"npm","name":"semver"}}]}`
	const withdrawn = `{"id":"WITHDRAWN","modified":"2024-01-01T00:00:00Z","withdrawn":"2024-01-02T00:00:00Z"}`
	q := osvQuery{Package: osvPackage{"npm", "semver"}, Version: "5.7.1"}
	dir := t.TempDir()
	mode := "complete"
	var pages []string
	client := &http.Client{Transport: osvTransport(func(req *http.Request) (*http.Response, error) {
		var p osvQuery
		if err := json.NewDecoder(req.Body).Decode(&p); err != nil {
			return nil, err
		}
		if p.Package != q.Package || p.Version != q.Version {
			return nil, fmt.Errorf("bad coordinate %v", p)
		}
		pages = append(pages, p.Page)
		status := 200
		var body string
		switch {
		case p.Page == "":
			body = `{"vulns":[` + withdrawn + `],"next_page_token":"more"}`
		case mode == "complete":
			body = `{"vulns":[` + live + `]}`
		case mode == "cycle":
			body = `{"next_page_token":"more"}`
		default:
			status = http.StatusTooManyRequests
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	if r := loadOSV(ctx, client, dir, q, false); r.Checked != "" || r.Issue == "" || len(pages) > 0 {
		t.Fatal(r, pages)
	}
	full := loadOSV(ctx, client, dir, q, true)
	if full.Issue != "" || full.Checked == "" || len(full.Matches) != 1 || full.Matches[0].ID != id || !reflect.DeepEqual(pages, []string{"", "more"}) {
		t.Fatal(full, pages)
	}
	for _, mode = range []string{"rate limited", "cycle"} {
		pages = nil
		r := loadOSV(ctx, client, dir, q, true)
		if r.Checked != full.Checked || !r.Stale || r.Issue == "" || !reflect.DeepEqual(r.Matches, full.Matches) || len(pages) != 2 {
			t.Fatal(mode, r, pages)
		}
		c := occurrence{Component: model.Component{ID: "dep", Kind: "package", Version: "5.7.1"}, Key: coordinate{"npm", "semver"}}
		f, _ := match(c, Snapshot{OSV: &osvSource{Results: map[string]osvResult{q.key(): r}}}, nil, nil)
		if len(f) != 1 || f[0].Status != unknown {
			t.Fatal(mode, f)
		}
		if cached := loadOSV(ctx, client, dir, q, false); !reflect.DeepEqual(cached, full) {
			t.Fatal("cache changed after incomplete refresh", cached)
		}
	}
	partial := loadOSV(ctx, client, t.TempDir(), q, true)
	if partial.Issue == "" || partial.Checked != "" {
		t.Fatal("partial page marked complete", partial)
	}
}

func TestOSVSourceAliasesAndSeverity(t *testing.T) {
	c := occurrence{Component: model.Component{ID: "x", Version: "1.0.0", Kind: "package"}, Key: coordinate{"npm", "demo"}}
	q, _ := osvCoordinate(c)
	const ghsa = "GHSA-aaaa-bbbb-cccc"
	const cve = "CVE-2024-12345"
	repo := Evidence{Source: "github-repository", ID: ghsa, Status: unaffected}
	s := &osvSource{Results: map[string]osvResult{q.key(): {Query: q, Matches: []osvMatch{{ID: ghsa, Aliases: []string{cve}}}}}}
	groups := map[string][]Evidence{ghsa: {repo}}
	addOSVMatches(c, s, groups, map[string]bool{})
	if len(groups) != 1 || len(groups[cve]) != 2 || groups[cve][1].Status != unaffected {
		t.Fatal(groups)
	}
	m := osvMatch{ID: ghsa, Aliases: []string{cve, "CVE-2024-23456"}}
	if m.groupID() != ghsa {
		t.Fatal("merged ambiguous aliases")
	}
	if got := osvSeverity(nil, []osvScore{{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, "low"); got != "critical" {
		t.Fatal(got)
	}
	if got := osvSeverity(nil, []osvScore{{"CVSS_V4", "invalid"}}, "MODERATE"); got != "medium" {
		t.Fatal(got)
	}
	if _, ok, err := decodeOSV(json.RawMessage(`{"id":"A","modified":"2024-01-01","affected":[{"package":{"name":"other","ecosystem":"npm"}}]}`), q); ok || err == nil {
		t.Fatal("unrelated record accepted")
	}
}

func TestOSVExactPublicVersion(t *testing.T) {
	for _, test := range []struct{ eco, raw, want string }{
		{"npm", "1", ""}, {"npm", "1.2", ""}, {"npm", "^1.2.3", ""},
		{"npm", "v1.2.3", "1.2.3"}, {"npm", "1.2.3-beta.1", "1.2.3-beta.1"},
		{"pypi", "5.1", "5.1"}, {"pypi", "5.1rc1", "5.1rc1"}, {"pypi", "5.1+local", ""},
	} {
		c := occurrence{Component: model.Component{Kind: "package", Version: test.raw}, Key: coordinate{test.eco, "demo"}}
		got, ok := osvCoordinate(c)
		if ok != (test.want != "") || got.Version != test.want {
			t.Errorf("%v: %v, %v", test, got, ok)
		}
	}
}
