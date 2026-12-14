package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type repoAdvisory struct {
	Digest     string `json:"recordDigest,omitempty"`
	CachedOnly bool   `json:"cachedOnly,omitempty"`
	ID         string `json:"ghsa_id"`
	CVE        string `json:"cve_id,omitempty"`
	Severity   string `json:"severity,omitempty"`
	State      string `json:"state"`
	Published  string `json:"published_at"`
	Updated    string `json:"updated_at"`
	Withdrawn  string `json:"withdrawn_at,omitempty"`
	Packages   []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Range string `json:"vulnerable_version_range"`
		Fixed string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

type repository struct {
	refreshFailed bool
	Checked       string         `json:"checkedAt,omitempty"`
	Issue         string         `json:"issue,omitempty"`
	Advisories    []repoAdvisory `json:"advisories"`
}

func repositoryAdvisoryURL(repo, id string) string {
	return "https://github.com/" + repo + "/security/advisories/" + id
}

// A product without a registry identity may only inherit one unambiguous
// package identity from the referenced advisory, across all its ranges.
func (a repoAdvisory) singlePackage() coordinate {
	var key coordinate
	for _, p := range a.Packages {
		k := normalized(p.Package.Ecosystem, p.Package.Name)
		if !supported(k) || (key != (coordinate{}) && key != k) {
			return coordinate{}
		}
		key = k
	}
	return key
}

type page struct {
	ETag, Next string
	Records    []repoAdvisory
}
type repoCache struct {
	Checked string
	Pages   map[string]page
	Records map[string]repoAdvisory
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)
var repositoryIDPath = regexp.MustCompile("^/repositories/[0-9]+/security-advisories$")
var ghsaID = regexp.MustCompile("^GHSA-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}$")

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("response exceeds size limit")
	}
	return b, e
}

func atomicFile(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".ravel-advisory-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}

type githubSource struct {
	client           *http.Client
	base, token, dir string
}

func (g githubSource) request(ctx context.Context, endpoint, etag string) (*http.Response, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if e != nil {
		return nil, e
	}
	base, err := url.Parse(g.base)
	if err != nil || req.URL.Scheme != base.Scheme || req.URL.Host != base.Host || req.URL.User != nil || (!strings.HasPrefix(req.URL.Path, "/repos/") && !repositoryIDPath.MatchString(req.URL.EscapedPath())) {
		return nil, errors.New("unexpected GitHub API endpoint")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	return g.client.Do(req)
}

func (g githubSource) loadPage(ctx context.Context, endpoint, route string, old page) (page, error) {
	res, e := g.request(ctx, endpoint, old.ETag)
	if e != nil {
		return page{}, e
	}
	// Repository renames redirect to the stable numeric GitHub API endpoint.
	if res.StatusCode == http.StatusMovedPermanently {
		loc, err := res.Location()
		res.Body.Close()
		if err != nil || loc.Scheme+"://"+loc.Host != g.base || loc.User != nil || loc.Fragment != "" || !repositoryIDPath.MatchString(loc.EscapedPath()) {
			return page{}, errors.New("unexpected repository redirect")
		}
		res, e = g.request(ctx, loc.String(), old.ETag)
		if e != nil {
			return page{}, e
		}
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified && old.ETag != "" {
		return old, nil
	}
	if res.StatusCode != 200 {
		return page{}, fmt.Errorf("repository API HTTP %d%s", res.StatusCode, retryHint(res))
	}
	b, e := readBounded(res.Body, 16<<20)
	if e != nil {
		return page{}, e
	}
	var p page
	var records []json.RawMessage
	if e = json.Unmarshal(b, &records); e != nil || records == nil {
		return page{}, errors.New("invalid advisory list")
	}
	for _, raw := range records {
		a, e := decodeAdvisory(raw)
		if e != nil {
			return page{}, e
		}
		p.Records = append(p.Records, a)
	}
	p.ETag = res.Header.Get("ETag")
	if m := nextLink.FindStringSubmatch(res.Header.Get("Link")); len(m) > 0 {
		next, e := url.Parse(m[1])
		if e != nil || next.User != nil || next.Fragment != "" || next.Scheme+"://"+next.Host != g.base || (next.EscapedPath() != route && !repositoryIDPath.MatchString(next.EscapedPath())) {
			return page{}, errors.New("unexpected repository pagination URL")
		}
		// GitHub also links to /repositories/{numeric_id}/security-advisories.
		// Replay the cursor on the original named repository.
		next.Path, next.RawPath = route, ""
		p.Next = next.String()
	}
	return p, nil
}

func (g githubSource) load(ctx context.Context, repo string, online bool) repository {
	route := "/repos/" + repo + "/security-advisories"
	first := g.base + route + "?state=published&sort=updated&direction=desc&per_page=100"
	cachePath := filepath.Join(g.dir, strings.TrimPrefix(digest([]byte(g.base+"|"+g.token+"|"+repo)), "sha256:")+".json")
	var old repoCache
	if b, e := os.ReadFile(cachePath); e == nil {
		if json.Unmarshal(b, &old) != nil {
			old = repoCache{}
		}
	}
	if !online {
		r := repository{Checked: old.Checked}
		if old.Checked == "" {
			r.Issue = "no cached repository inventory"
		}
		for _, a := range old.Records {
			r.Advisories = append(r.Advisories, a)
		}
		slices.SortFunc(r.Advisories, func(a, b repoAdvisory) int { return strings.Compare(a.ID, b.ID) })
		return r
	}
	fresh := repoCache{Pages: map[string]page{}, Records: map[string]repoAdvisory{}}
	var problem error
	for endpoint := first; endpoint != ""; {
		if _, ok := fresh.Pages[endpoint]; ok || len(fresh.Pages) >= 200 {
			problem = errors.New("repository pagination limit or cycle")
			break
		}
		p, e := g.loadPage(ctx, endpoint, route, old.Pages[endpoint])
		if e != nil {
			problem = e
			break
		}
		fresh.Pages[endpoint] = p
		for _, r := range p.Records {
			fresh.Records[r.ID] = r
		}
		endpoint = p.Next
	}
	if problem == nil && len(fresh.Pages) > 1 {
		before := fresh.Pages[first]
		after, e := g.loadPage(ctx, first, route, before)
		if e != nil || before.ETag == "" || after.ETag != before.ETag {
			problem = errors.New("repository list changed during pagination")
		}
	}
	// Retain explicit withdrawals. A record disappearing from the list is not proof of withdrawal.
	completeList := problem == nil
	for _, id := range slices.Sorted(maps.Keys(old.Records)) {
		r := old.Records[id]
		if _, ok := fresh.Records[id]; ok {
			continue
		}
		r.CachedOnly = true
		if completeList && r.Withdrawn == "" {
			updated, e := g.byID(ctx, g.base+route+"/"+id, id)
			if e == nil {
				r = updated
			} else {
				problem = errors.New("previously listed advisory could not be confirmed: " + id + ": " + e.Error())
			}
		}
		fresh.Records[id] = r
	}
	var result repository
	if problem == nil {
		fresh.Checked = time.Now().UTC().Format(time.RFC3339Nano)
		b, e := json.Marshal(fresh)
		if e == nil {
			e = atomicFile(cachePath, b)
		}
		if e != nil {
			result.Issue = "repository cache write failed"
		}
		result.Checked = fresh.Checked
	} else {
		result.Checked = old.Checked
		result.Issue = problem.Error()
		result.refreshFailed = true
	}
	for _, r := range fresh.Records {
		result.Advisories = append(result.Advisories, r)
	}
	slices.SortFunc(result.Advisories, func(a, b repoAdvisory) int { return strings.Compare(a.ID, b.ID) })
	return result
}

func (g githubSource) byID(ctx context.Context, endpoint, id string) (repoAdvisory, error) {
	var a repoAdvisory
	res, e := g.request(ctx, endpoint, "")
	if e != nil {
		return a, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return a, fmt.Errorf("previous advisory recheck HTTP %d", res.StatusCode)
	}
	b, e := readBounded(res.Body, 2<<20)
	if e != nil {
		return a, e
	}
	a, e = decodeAdvisory(b)
	if e != nil || a.ID != id {
		return a, errors.New("previous advisory no longer publicly confirmed")
	}
	return a, nil
}

func decodeAdvisory(raw []byte) (repoAdvisory, error) {
	var a repoAdvisory
	if e := json.Unmarshal(raw, &a); e != nil || !ghsaID.MatchString(a.ID) || a.State != "published" || a.Published == "" {
		return a, errors.New("invalid published repository advisory")
	}
	a.Digest = digest(raw)
	a.CachedOnly = false
	return a, nil
}

func retryHint(r *http.Response) string {
	if s := r.Header.Get("Retry-After"); s != "" {
		return " (Retry-After: " + s + ")"
	}
	if r.Header.Get("X-RateLimit-Remaining") == "0" {
		return " (rate limit resets at Unix time " + r.Header.Get("X-RateLimit-Reset") + ")"
	}
	return ""
}
