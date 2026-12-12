package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRepositoryPageRefresh(t *testing.T) {
	const id = "GHSA-aaaa-bbbb-cccc"
	var state string
	record := func(updated, withdrawn string) string {
		return fmt.Sprintf(`{"ghsa_id":"%s","state":"published","published_at":"2001-01-01","updated_at":"%s","withdrawn_at":"%s"}`, id, updated, withdrawn)
	}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/repos/demo/lib/security-advisories") {
			t.Errorf("unexpected API path %s", r.URL)
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, id) {
			if state == "missing" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, record("v3", "v3"))
			return
		}
		if r.URL.Query().Get("after") == "cursor" {
			if state == "failed" {
				http.Error(w, "wait", 429)
				return
			}
			if state == "removed" || state == "missing" {
				fmt.Fprint(w, "[]")
				return
			}
			fmt.Fprint(w, "["+record(state, "")+"]")
			return
		}
		w.Header().Set("ETag", `"p1"`)
		if r.Header.Get("If-None-Match") == `"p1"` {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("Link", "<"+server.URL+"/repositories/123/security-advisories?after=cursor>; rel=\"next\"")
		fmt.Fprint(w, "[]")
	}))
	defer server.Close()
	g := githubSource{client: server.Client(), base: server.URL, dir: t.TempDir()}
	for _, rev := range []string{"v1", "v2"} {
		state = rev
		r := g.load(context.Background(), "demo/lib", true)
		if r.Issue != "" || len(r.Advisories) != 1 || r.Advisories[0].Updated != rev {
			t.Fatalf("%+v", r)
		}
	}
	for _, failure := range []string{"failed", "missing"} {
		state = failure
		r := g.load(context.Background(), "demo/lib", true)
		if r.Issue == "" || r.Checked == "" || len(r.Advisories) != 1 || r.Advisories[0].Updated != "v2" || !r.Advisories[0].CachedOnly {
			t.Fatalf("%+v", r)
		}
	}
	state = "removed"
	r := g.load(context.Background(), "demo/lib", true)
	if r.Issue != "" || r.Advisories[0].Withdrawn != "v3" {
		t.Fatalf("%+v", r)
	}
}
