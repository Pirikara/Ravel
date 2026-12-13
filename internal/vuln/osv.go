package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	semver "github.com/Masterminds/semver/v3"
)

const osvEndpoint = "https://api.osv.dev/v1/query"

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
	Page    string     `json:"page_token,omitempty"`
}

func (q osvQuery) key() string {
	return q.Package.Ecosystem + "/" + q.Package.Name + "@" + q.Version
}

func osvCoordinate(c occurrence) (osvQuery, bool) {
	if !supported(c.Key) || c.IdentityIssue != "" || c.Kind == "application" {
		return osvQuery{}, false
	}
	version := c.Version
	ecosystem := "npm"
	if c.Key.Ecosystem == "pypi" {
		ecosystem = "PyPI"
		if _, ok := parsed(system(c.Key.Ecosystem), version); !ok || strings.Contains(version, "+") {
			return osvQuery{}, false
		}
	} else {
		version = strings.TrimPrefix(version, "v")
		if _, err := semver.StrictNewVersion(version); err != nil {
			return osvQuery{}, false
		}
	}
	return osvQuery{Package: osvPackage{ecosystem, c.Key.Name}, Version: version}, true
}

type osvRange struct {
	Type   string              `json:"type"`
	Repo   string              `json:"repo,omitempty"`
	Events []map[string]string `json:"events"`
}

type osvMatch struct {
	ID       string     `json:"id"`
	Aliases  []string   `json:"aliases,omitempty"`
	Origins  []string   `json:"sourceUrls,omitempty"`
	Ranges   []osvRange `json:"ranges,omitempty"`
	Severity string     `json:"severity,omitempty"`
	Modified string     `json:"modified"`
	Digest   string     `json:"recordDigest"`
}

type osvResult struct {
	Query   osvQuery   `json:"query"`
	Checked string     `json:"checkedAt,omitempty"`
	Matches []osvMatch `json:"matches,omitempty"`
	Issue   string     `json:"issue,omitempty"`
	Stale   bool       `json:"stale,omitempty"`
}

type osvSource struct {
	Results map[string]osvResult `json:"results"`
}

// The versioned query returns the full records selected by OSV for this exact
// release. Keep the original attribution and ranges of the matching package.
func decodeOSV(raw json.RawMessage, q osvQuery) (osvMatch, bool, error) {
	var rec struct {
		ID, Modified, Withdrawn string
		Aliases                 []string
		Severity                []osvScore
		Database                struct{ Severity string } `json:"database_specific"`
		Affected                []struct {
			Package  osvPackage
			Ranges   []osvRange
			Severity []osvScore
			Database struct{ Source string } `json:"database_specific"`
		}
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return osvMatch{}, false, err
	}
	if rec.ID == "" || rec.Modified == "" {
		return osvMatch{}, false, errors.New("OSV record lacks an ID or modification time")
	}
	if rec.Withdrawn != "" {
		return osvMatch{}, false, nil
	}
	m := osvMatch{ID: rec.ID, Modified: rec.Modified, Aliases: rec.Aliases, Digest: digest(raw)}
	matched := false
	var scores []osvScore
	for _, a := range rec.Affected {
		if a.Package.Ecosystem != q.Package.Ecosystem || osvName(a.Package) != osvName(q.Package) {
			continue
		}
		matched = true
		if a.Database.Source != "" {
			m.Origins = append(m.Origins, a.Database.Source)
		}
		m.Ranges = append(m.Ranges, a.Ranges...)
		scores = append(scores, a.Severity...)
	}
	if !matched {
		return osvMatch{}, false, fmt.Errorf("OSV record %s has no matching package", rec.ID)
	}
	m.Severity = osvSeverity(scores, rec.Severity, rec.Database.Severity)
	slices.Sort(m.Origins)
	m.Origins = slices.Compact(m.Origins)
	return m, true, nil
}

func osvName(p osvPackage) string {
	if p.Ecosystem == "PyPI" {
		return normalized("pypi", p.Name).Name
	}
	return p.Name
}

type osvPage struct {
	Vulns []json.RawMessage `json:"vulns"`
	Next  string            `json:"next_page_token"`
	Error json.RawMessage   `json:"error"`
}

func osvQueryPage(ctx context.Context, client *http.Client, query osvQuery) (*osvPage, error) {
	body, err := json.Marshal(query)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, osvEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV API HTTP %d%s", res.StatusCode, retryHint(res))
	}
	b, err := readBounded(res.Body, 32<<20)
	if err != nil {
		return nil, err
	}
	var page *osvPage
	if err := json.Unmarshal(b, &page); err != nil {
		return nil, err
	}
	if page == nil || len(page.Error) != 0 {
		return nil, errors.New("invalid OSV response")
	}
	return page, nil
}

func fetchOSV(ctx context.Context, client *http.Client, q osvQuery) (osvResult, error) {
	r := osvResult{Query: q}
	tokens := map[string]bool{}
	records := map[string]string{}
	for {
		if tokens[q.Page] || len(tokens) >= 200 {
			return r, errors.New("OSV pagination limit or cycle")
		}
		tokens[q.Page] = true
		page, err := osvQueryPage(ctx, client, q)
		if err != nil {
			return r, err
		}
		for _, raw := range page.Vulns {
			m, ok, err := decodeOSV(raw, q)
			if err != nil {
				return r, err
			}
			if !ok {
				continue
			}
			if old, exists := records[m.ID]; exists {
				if old != m.Digest {
					return r, fmt.Errorf("OSV record %s changed during pagination", m.ID)
				}
				continue
			}
			records[m.ID] = m.Digest
			r.Matches = append(r.Matches, m)
		}
		if page.Next == "" {
			r.Checked = time.Now().UTC().Format(time.RFC3339Nano)
			break
		}
		q.Page = page.Next
	}
	slices.SortFunc(r.Matches, func(a, b osvMatch) int { return strings.Compare(a.ID, b.ID) })
	return r, nil
}

func loadOSV(ctx context.Context, client *http.Client, dir string, q osvQuery, online bool) osvResult {
	path := filepath.Join(dir, "osv-query-v1-"+strings.TrimPrefix(digest([]byte(q.key())), "sha256:")+".json")
	var cached osvResult
	b, err := os.ReadFile(path)
	hasCache := err == nil && json.Unmarshal(b, &cached) == nil && cached.Query == q && cached.Checked != "" && cached.Issue == ""
	if !online {
		if hasCache {
			return cached
		}
		return osvResult{Query: q, Issue: "no complete cached OSV query for this version"}
	}
	fresh, err := fetchOSV(ctx, client, q)
	if err != nil {
		if hasCache {
			cached.Issue = "using cached OSV query after refresh failed: " + err.Error()
			cached.Stale = true
			return cached
		}
		fresh.Issue = err.Error()
		return fresh
	}
	b, err = json.Marshal(fresh)
	if err == nil {
		err = atomicFile(path, b)
	}
	if err != nil {
		fresh.Issue = "OSV query could not be cached: " + err.Error()
	}
	return fresh
}

func collectOSV(ctx context.Context, dir string, occs []occurrence, online bool) *osvSource {
	queries := map[string]osvQuery{}
	for _, c := range occs {
		if q, ok := osvCoordinate(c); ok {
			queries[q.key()] = q
		}
	}
	keys := slices.Sorted(maps.Keys(queries))
	results := make([]osvResult, len(keys))
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var wg sync.WaitGroup
	jobs := make(chan int)
	for range min(4, len(keys)) {
		wg.Go(func() {
			for i := range jobs {
				results[i] = loadOSV(ctx, client, dir, queries[keys[i]], online)
			}
		})
	}
	for i := range keys {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	s := &osvSource{Results: make(map[string]osvResult, len(keys))}
	for i, k := range keys {
		s.Results[k] = results[i]
	}
	return s
}

func (m osvMatch) uniqueAlias(pattern *regexp.Regexp) (id string, ambiguous bool) {
	for _, alias := range m.Aliases {
		if pattern.MatchString(alias) {
			if id != "" && id != alias {
				return "", true
			}
			id = alias
		}
	}
	return id, false
}

// Multiple CVE aliases are recorded as published. They do not establish
// which CVE an upstream package-specific assessment should be grouped under.
func (m osvMatch) groupID() string {
	if cveID.MatchString(m.ID) {
		return m.ID
	}
	id, ambiguous := m.uniqueAlias(cveID)
	if ambiguous {
		return m.ID
	}
	if id != "" {
		return id
	}
	if ghsa, _ := m.uniqueAlias(ghsaID); ghsa != "" && !ghsaID.MatchString(m.ID) {
		return ghsa
	}
	return m.ID
}

// Publish a fix only for an explicit introduced/fixed interval containing this
// release. Some records describe several maintained lines in descending order.
func (m osvMatch) fixedVersion(c occurrence) string {
	sys := system(c.Key.Ecosystem)
	v, ok := parsed(sys, c.Version)
	if !ok {
		return ""
	}
	fix := ""
	for _, r := range m.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		for i := 0; i < len(r.Events); i += 2 {
			start := r.Events[i]["introduced"]
			if start == "" || i+1 >= len(r.Events) {
				return ""
			}
			end := r.Events[i+1]["fixed"]
			upper, ok := parsed(sys, end)
			if !ok {
				return ""
			}
			if start != "0" {
				lower, ok := parsed(sys, start)
				if !ok || lower.Compare(upper) >= 0 {
					return ""
				}
				if v.Compare(lower) < 0 {
					continue
				}
			}
			if v.Compare(upper) < 0 {
				if fix != "" && fix != end {
					return ""
				}
				fix = end
			}
		}
	}
	return fix
}

func addOSVMatches(c occurrence, s *osvSource, groups map[string][]Evidence, rangeGaps map[string]bool) []Issue {
	q, ok := osvCoordinate(c)
	if !ok {
		return []Issue{{c.ID, "osv", "requires an identified npm or PyPI distribution and a concrete version"}}
	}
	r, ok := s.Results[q.key()]
	if !ok || r.Query != q {
		return []Issue{{c.ID, "osv", "missing OSV query for this version"}}
	}
	var issues []Issue
	if r.Issue != "" {
		issues = append(issues, Issue{c.ID, "osv", r.Issue})
	}
	// A repository advisory may have been published before receiving a CVE.
	// Only move its evidence when all observed mappings for its GHSA agree.
	cveByGHSA := map[string]string{}
	for _, m := range r.Matches {
		st := affected
		if r.Stale {
			st = unknown
		}
		key := m.groupID()
		_, ambiguous := m.uniqueAlias(cveID)
		if !r.Stale && (cveID.MatchString(key) || ambiguous) {
			for _, alias := range append(slices.Clone(m.Aliases), m.ID) {
				if !ghsaID.MatchString(alias) {
					continue
				}
				if prior, exists := cveByGHSA[alias]; ambiguous || exists && prior != key {
					cveByGHSA[alias] = ""
				} else {
					cveByGHSA[alias] = key
				}
			}
		}
		ev := Evidence{
			Source: "osv", ID: m.ID, URL: "https://osv.dev/vulnerability/" + url.PathEscape(m.ID),
			SourceURLs: m.Origins, Aliases: m.Aliases, OSVRanges: m.Ranges, Fixed: m.fixedVersion(c),
			Updated: m.Modified, Digest: m.Digest, Status: st, Severity: m.Severity,
		}
		groups[key] = append(groups[key], ev)
	}
	for _, alias := range slices.Sorted(maps.Keys(cveByGHSA)) {
		key := cveByGHSA[alias]
		if key != "" && len(groups[alias]) > 0 {
			groups[key] = append(groups[key], groups[alias]...)
			delete(groups, alias)
			rangeGaps[key] = rangeGaps[key] || rangeGaps[alias]
		}
	}
	return issues
}
