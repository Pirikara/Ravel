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
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	packageurl "github.com/package-url/packageurl-go"
)

var fullGitCommit = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

const osvEndpoint = "https://api.osv.dev/v1/query"

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvQuery struct {
	LocalRanges bool       `json:"evaluateRanges,omitempty"`
	Package     osvPackage `json:"package"`
	Version     string     `json:"version,omitempty"`
	Commit      string     `json:"commit,omitempty"`
	OSRelease   string     `json:"osRelease,omitempty"`
	GitRepo     string     `json:"gitRepository,omitempty"`
	Selector    string     `json:"selector,omitempty"`
	Page        string     `json:"page_token,omitempty"`
}

func (q osvQuery) key() string {
	key := q.Package.Ecosystem + "/" + q.Package.Name + "@" + q.Version + q.Commit
	if q.LocalRanges {
		key += ":ranges"
	}
	if q.OSRelease != "" {
		key += ":" + q.OSRelease
	}
	if q.GitRepo != "" {
		key += ":" + q.GitRepo
	}
	if q.Selector != "" {
		key += "?" + q.Selector
	}
	return key
}

func osvCoordinate(c occurrence) (osvQuery, bool) {
	// An explicitly pinned checkout has a stronger identity than a version
	// claimed by a fork. Require the advisory to identify the same repository.
	if c.Commit != "" && len(c.Repositories) == 1 && (c.IdentityIssue == "VCS or local distribution" || c.IdentityIssue == "source-qualified package" || c.IdentityIssue == "" && ecosystems[c.Key.Ecosystem].osv == "") {
		for repo, explicit := range c.Repositories {
			if explicit {
				return osvQuery{Package: osvPackage{c.Key.Ecosystem, c.Key.Name}, Commit: c.Commit, GitRepo: repo}, true
			}
		}
	}
	if !supported(c.Key) || c.IdentityIssue != "" || c.Kind == "application" && !slices.ContainsFunc(c.Evidence, func(e model.Evidence) bool { return e.Collector == "go-buildinfo" }) {
		return osvQuery{}, false
	}
	name := c.Key.Name
	eco := ecosystems[c.Key.Ecosystem].osv
	v := c.Version
	selector := ""
	osrelease := ""
	if c.Key.Ecosystem == "julia" {
		p, err := packageurl.FromString(c.PURL)
		if err != nil {
			return osvQuery{}, false
		}
		if uuid := p.Qualifiers.Map()["uuid"]; uuid != "" {
			selector = "uuid=" + uuid
		} else {
			return osvQuery{}, false
		}
	}
	if osType(c.Key.Ecosystem) {
		eco = distroEcosystem(c)
		if strings.HasPrefix(eco, "Debian:") || strings.HasPrefix(eco, "Ubuntu:") || strings.HasPrefix(eco, "Alpine:") {
			if c.SourcePackage == nil || c.SourcePackage.Name == "" {
				return osvQuery{}, false
			}
			name, v = c.SourcePackage.Name, c.SourcePackage.Version
		} else {
			p, err := packageurl.FromString(c.PURL)
			if err != nil {
				return osvQuery{}, false
			}
			name = p.Name
			if eco == "Red Hat" || eco == "SUSE" {
				osrelease = strings.TrimPrefix(p.Qualifiers.Map()["distro"], p.Namespace+"-")
			}
			if arch := p.Qualifiers.Map()["arch"]; arch != "" {
				selector = "arch=" + arch
			} else {
				return osvQuery{}, false
			}
		}
	}
	if c.Key.Ecosystem == "githubactions" && fullGitCommit.MatchString(v) {
		return osvQuery{Package: osvPackage{eco, name}, Commit: v}, true
	}
	version, ok := releaseVersion(c.Key, v)
	if !ok || eco == "" {
		return osvQuery{}, false
	}
	return osvQuery{LocalRanges: c.Key.Ecosystem == "githubactions" || c.Key.Ecosystem == "wordpress-plugin", Package: osvPackage{eco, name}, Version: version, Selector: selector, OSRelease: osrelease}, true
}

type osvRange struct {
	Type   string              `json:"type"`
	Repo   string              `json:"repo,omitempty"`
	Events []map[string]string `json:"events"`
}

type osvMatch struct {
	Published string     `json:"published,omitempty"`
	Uncertain bool       `json:"uncertain,omitempty"`
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases,omitempty"`
	Origins   []string   `json:"sourceUrls,omitempty"`
	Ranges    []osvRange `json:"ranges,omitempty"`
	Severity  string     `json:"severity,omitempty"`
	Modified  string     `json:"modified"`
	Digest    string     `json:"recordDigest"`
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
		ID, Published, Modified, Withdrawn string
		Aliases                            []string
		Severity                           []osvScore
		Database                           struct{ Severity string } `json:"database_specific"`
		Affected                           []struct {
			Package  struct{ Name, Ecosystem, PURL string }
			Versions []string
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
	if rec.Withdrawn != "" || maintenanceUpdate(q.Package.Ecosystem, rec.ID) {
		return osvMatch{}, false, nil
	}
	m := osvMatch{ID: rec.ID, Published: rec.Published, Modified: rec.Modified, Aliases: rec.Aliases, Digest: digest(raw)}
	if q.GitRepo != "" {
		// A commit-only response does not identify the affected entry when a
		// single advisory covers several products or unrelated ranges.
		m.Uncertain = len(rec.Affected) != 1
	}
	coordinateSeen := false
	matched := false
	var scores []osvScore
	for _, a := range rec.Affected {
		if q.GitRepo != "" {
			// A commit can be shared by forks and monorepo siblings. Keep only
			// GIT entries naming this package and its declared repository.
			if ecosystem := ecosystems[q.Package.Ecosystem].osv; ecosystem != "" && a.Package.Ecosystem != ecosystem {
				continue
			}
			if slices.ContainsFunc(a.Ranges, func(r osvRange) bool { return r.Type != "GIT" || repoName(r.Repo) != q.GitRepo }) {
				m.Uncertain = true
			}
			if a.Package.Name == "" || normalized(q.Package.Ecosystem, a.Package.Name) != normalized(q.Package.Ecosystem, q.Package.Name) || !slices.ContainsFunc(a.Ranges, func(r osvRange) bool { return r.Type == "GIT" && repoName(r.Repo) == q.GitRepo }) {
				continue
			}
		} else if !osvRecordEcosystem(q, a.Package.Ecosystem) || osvName(osvPackage{a.Package.Ecosystem, a.Package.Name}) != osvName(q.Package) {
			continue
		}
		coordinateSeen = true
		if q.LocalRanges {
			holds, known := entryApplies(q, a.Versions, a.Ranges)
			if known && !holds {
				continue
			}
			m.Uncertain = m.Uncertain || !known
		}
		if q.Selector != "" {
			field, value, _ := strings.Cut(q.Selector, "=")
			var quals map[string]string
			if a.Package.PURL != "" {
				p, err := packageurl.FromString(a.Package.PURL)
				if err != nil {
					return osvMatch{}, false, fmt.Errorf("invalid affected PURL in %s", rec.ID)
				}
				quals = p.Qualifiers.Map()
			}
			actual := quals[field]
			if field == "uuid" && actual == "" {
				return osvMatch{}, false, fmt.Errorf("no Julia UUID in %s", rec.ID)
			}
			if actual != "" && actual != value && !(field == "arch" && actual == "noarch") {
				continue
			}
			if field == "arch" || field == "uuid" {
				holds, known := entryApplies(q, a.Versions, a.Ranges)
				if !known {
					return osvMatch{}, false, fmt.Errorf("unresolved release conditions in %s", rec.ID)
				}
				if !holds {
					continue
				}
			}
		}
		matched = true
		if a.Database.Source != "" {
			m.Origins = append(m.Origins, a.Database.Source)
		}
		m.Ranges = append(m.Ranges, a.Ranges...)
		scores = append(scores, a.Severity...)
	}
	if !matched && (coordinateSeen || q.GitRepo != "" || q.OSRelease != "") {
		return osvMatch{}, false, nil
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
	switch p.Ecosystem {
	case "NuGet", "GitHub Actions":
		return strings.ToLower(p.Name)
	case "SwiftURL":
		return strings.ToLower(normalized("swift", p.Name).Name)
	}
	return p.Name
}

type osvPage struct {
	Vulns []json.RawMessage `json:"vulns"`
	Next  string            `json:"next_page_token"`
	Error json.RawMessage   `json:"error"`
}

func osvQueryPage(ctx context.Context, client *http.Client, query osvQuery) (*osvPage, error) {
	var request any
	if query.GitRepo != "" {
		request = struct {
			Commit string `json:"commit"`
			Page   string `json:"page_token,omitempty"`
		}{query.Commit, query.Page}
	} else {
		if query.LocalRanges {
			query.Version = ""
			query.LocalRanges = false
		}
		query.OSRelease = ""
		query.Selector = ""
		request = query
	}
	body, err := json.Marshal(request)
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
	eachIndex(len(keys), func(i int) { results[i] = loadOSV(ctx, client, dir, queries[keys[i]], online) })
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
	v := c.Version
	if (c.Key.Ecosystem == "deb" || strings.HasPrefix(distroEcosystem(c), "Alpine:")) && c.SourcePackage != nil {
		v = c.SourcePackage.Version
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
			againstFix, ok := compareRelease(c.Key, v, end)
			if !ok {
				return ""
			}
			if start != "0" {
				order, ok := compareRelease(c.Key, start, end)
				if !ok || order >= 0 {
					return ""
				}
				cmp, ok := compareRelease(c.Key, v, start)
				if !ok {
					return ""
				}
				if cmp < 0 {
					continue
				}
			}
			if againstFix < 0 {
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
		reason := "no exact public package release for OSV"
		switch {
		case c.IdentityIssue != "":
			reason = c.IdentityIssue
		case osType(c.Key.Ecosystem) && distroEcosystem(c) == "":
			reason = "no OSV distribution feed mapped to this OS release"
		case osType(c.Key.Ecosystem):
			reason = "missing distribution source package, architecture, or release version"
		case ecosystems[c.Key.Ecosystem].osv == "":
			reason = "no OSV version feed mapped to this ecosystem"
		}
		return []Issue{{Component: c.ID, Source: "osv", Reason: reason}}
	}
	r, ok := s.Results[q.key()]
	if !ok || r.Query != q {
		return []Issue{{Component: c.ID, Source: "osv", Reason: "missing OSV query for this version"}}
	}
	var issues []Issue
	if q.OSRelease != "" {
		issues = append(issues, Issue{Component: c.ID, Source: "osv", Reason: "standard OS release streams checked; optional module and extended-support selections are unknown"})
	}
	if r.Issue != "" {
		issues = append(issues, Issue{Component: c.ID, Source: "osv", Reason: r.Issue})
	}
	// A repository advisory may have been published before receiving a CVE.
	// Only move its evidence when all observed mappings for its GHSA agree.
	cveByGHSA := map[string]string{}
	recordAlias := func(ghsa, cve string) {
		if prior, exists := cveByGHSA[ghsa]; exists && prior != cve {
			cveByGHSA[ghsa] = ""
		} else {
			cveByGHSA[ghsa] = cve
		}
	}
	for key, entries := range groups {
		if !cveID.MatchString(key) {
			continue
		}
		for _, ev := range entries {
			if ev.Source == "github-repository" && ghsaID.MatchString(ev.ID) {
				recordAlias(ev.ID, key)
			}
		}
	}
	observed := r.Checked
	if r.Stale || r.Issue != "" {
		observed = ""
	}
	for _, m := range r.Matches {
		st := affected
		if r.Stale || m.Uncertain {
			st = unknown
		}
		key := m.groupID()
		_, ambiguous := m.uniqueAlias(cveID)
		if !r.Stale && (cveID.MatchString(key) || ambiguous) {
			for _, alias := range append(slices.Clone(m.Aliases), m.ID) {
				if !ghsaID.MatchString(alias) {
					continue
				}
				if ambiguous {
					recordAlias(alias, "")
				} else {
					recordAlias(alias, key)
				}
			}
		}
		ev := Evidence{
			OSVQuery: &q, Source: "osv", ID: m.ID, URL: "https://osv.dev/vulnerability/" + url.PathEscape(m.ID),
			SourceURLs: m.Origins, Aliases: m.Aliases, OSVRanges: m.Ranges, Fixed: m.fixedVersion(c),
			Observed: observed, Published: m.Published, Updated: m.Modified, Digest: m.Digest, Status: st, Severity: m.Severity,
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

// The corresponding distro feeds publish bugfix and enhancement errata as
// well as security updates. Those records alone are not vulnerabilities.
func maintenanceUpdate(eco, id string) bool {
	switch {
	case strings.HasPrefix(eco, "AlmaLinux:"):
		return strings.HasPrefix(id, "ALBA-") || strings.HasPrefix(id, "ALEA-")
	case strings.HasPrefix(eco, "Rocky Linux:"):
		return strings.HasPrefix(id, "RLBA-") || strings.HasPrefix(id, "RLEA-")
	case eco == "Red Hat":
		return !strings.HasPrefix(id, "RHSA-") && !cveID.MatchString(id)
	case eco == "SUSE" || strings.HasPrefix(eco, "openSUSE:"):
		return strings.HasPrefix(id, "SUSE-FU-") || strings.HasPrefix(id, "SUSE-RU-") || strings.HasPrefix(id, "SUSE-OU-")
	}
	return false
}

// The service selected the package and release. A record can still contain
// several architecture- or UUID-specific entries with independent intervals.
func entryApplies(q osvQuery, versions []string, ranges []osvRange) (bool, bool) {
	eco := "rpm"
	switch q.Package.Ecosystem {
	case "Wolfi", "Chainguard":
		eco = "apk"
	case "Julia":
		eco = "julia"
	case "GitHub Actions":
		eco = "githubactions"
	case "WordPress:Plugin":
		eco = "wordpress-plugin"
	}
	k := coordinate{eco, q.Package.Name}
	if slices.Contains(versions, q.Version) {
		return true, true
	}
	known := true
	for _, r := range ranges {
		if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
			known = false
			continue
		}
		active := false
		for _, ev := range r.Events {
			if len(ev) != 1 {
				return false, false
			}
			for kind, bound := range ev {
				if kind == "introduced" && bound == "0" {
					active = true
					continue
				}
				cmp, ok := compareRelease(k, q.Version, bound)
				if !ok {
					return false, false
				}
				switch kind {
				case "introduced":
					if cmp >= 0 {
						active = true
					}
				case "fixed", "limit":
					if active && cmp < 0 {
						return true, true
					}
					active = false
				case "last_affected":
					if active && cmp <= 0 {
						return true, true
					}
					active = false
				default:
					return false, false
				}
			}
		}
		if active {
			return true, true
		}
	}
	return false, known && (len(versions) > 0 || len(ranges) > 0)
}

func osvRecordEcosystem(q osvQuery, record string) bool {
	if q.OSRelease == "" {
		return record == q.Package.Ecosystem
	}
	major, minor, _ := strings.Cut(q.OSRelease, ".")
	switch q.Package.Ecosystem {
	case "Red Hat":
		prefix := "Red Hat:enterprise_linux:"
		return record == prefix+q.OSRelease || record == prefix+major || record == prefix+major+"::baseos" || record == prefix+major+"::appstream"
	case "SUSE":
		return record == "SUSE:Linux Enterprise Module for Basesystem "+major+" SP"+minor || record == "SUSE:Linux Enterprise Server "+major+" SP"+minor
	}
	return false
}
