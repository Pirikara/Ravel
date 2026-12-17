package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
)

type Snapshot struct {
	RefreshFailures   map[string]string     `json:"refreshFailures,omitempty"`
	RPM               *rpmUpdates           `json:"rpmUpdates,omitempty"`
	Format            string                `json:"format"`
	Inventory         string                `json:"inventoryDigest"`
	RepositoryEnabled bool                  `json:"repositoryEnabled"`
	CVEEnabled        bool                  `json:"cveEnabled"`
	Development       []model.Development   `json:"development"`
	EnrichmentIssues  []model.Issue         `json:"enrichmentIssues,omitempty"`
	Repositories      map[string]repository `json:"repositories"`
	CVE               cveSource             `json:"cve"`
	OSV               *osvSource            `json:"osv,omitempty"`
}
type Options struct {
	Network, Repository, CVE, OSV, RPM bool
	CacheDir, CVEList                  string
}

func Collect(ctx context.Context, doc model.Document, o Options) (Snapshot, error) {
	if o.CacheDir == "" {
		d, e := os.UserCacheDir()
		if e != nil {
			return Snapshot{}, e
		}
		o.CacheDir = filepath.Join(d, "ravel", "advisories")
	}
	dir, e := filepath.Abs(o.CacheDir)
	if e != nil {
		return Snapshot{}, e
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return Snapshot{}, e
	}
	hash, e := inventoryDigest(doc)
	if e != nil {
		return Snapshot{}, e
	}
	s := Snapshot{Format: "ravel-advisories-2", Inventory: hash, RepositoryEnabled: o.Repository, CVEEnabled: o.CVE, Development: recordedRepositories(doc), Repositories: map[string]repository{}}
	s.RefreshFailures = map[string]string{}
	if o.Repository || o.OSV {
		metadataPath := filepath.Join(dir, "upstreams-v1-"+strings.TrimPrefix(hash, "sha256:")+".json")
		if !o.Repository {
			metadataPath += ".composer"
		}
		if o.Network {
			withOrigins := doc
			withOrigins.Development = s.Development
			if o.Repository {
				s.Development, s.EnrichmentIssues, e = enrichMissing(ctx, withOrigins)
			} else {
				s.Development, s.EnrichmentIssues, e = enrichVersionProjects(ctx, withOrigins, s.Development, true)
			}
			if e != nil {
				return s, e
			}
			previous := restoreUpstreams(metadataPath, &s)
			cached, err := json.Marshal(append(slices.Clone(s.Development), previous...))
			if err != nil {
				return s, err
			}
			if err = atomicFile(metadataPath, cached); err != nil {
				s.EnrichmentIssues = append(s.EnrichmentIssues, model.Issue{Code: "upstream_metadata_cache_write_failed"})
			}
			for _, d := range previous {
				d.Status = "cached_registry_metadata"
				s.Development = append(s.Development, d)
			}
		} else if cached, err := os.ReadFile(metadataPath); err == nil {
			var development []model.Development
			if json.Unmarshal(cached, &development) == nil {
				s.Development = development
			} else {
				s.EnrichmentIssues = append(s.EnrichmentIssues, model.Issue{Code: "invalid_cached_upstream_metadata"})
			}
		}
	}
	occs, e := inventory(doc, s.Development)
	if e != nil {
		return s, e
	}
	lookups := map[coordinate]bool{}
	repos := map[string]bool{}
	for _, c := range occs {
		if !supported(c.Key) {
			continue
		}
		lookups[c.Key] = true
		for r := range c.Repositories {
			repos[r] = true
		}
	}
	if o.Repository {
		// The token is sent only to the fixed GitHub API origin.
		g := githubSource{client: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, base: "https://api.github.com", dir: dir, token: os.Getenv("RAVEL_GITHUB_TOKEN")}
		names := make([]string, 0, len(repos))
		for r := range repos {
			names = append(names, r)
		}
		slices.Sort(names)
		loaded := make([]repository, len(names))
		eachIndex(len(names), func(i int) { loaded[i] = g.load(ctx, names[i], o.Network) })
		for i, r := range names {
			s.Repositories[r] = loaded[i]
			if loaded[i].refreshFailed {
				s.RefreshFailures["github:"+r] = loaded[i].Checked
			}
			for _, a := range s.Repositories[r].Advisories {
				if a.Withdrawn == "" && !a.CachedOnly && cveID.MatchString(a.CVE) && lookups[a.singlePackage()] {
					lookups[coordinate{advisoryIndex, repositoryAdvisoryURL(r, a.ID)}] = true
				}
			}
		}
	}
	if o.CVE && len(lookups) > 0 {
		keys := slices.Collect(maps.Keys(lookups))
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].Ecosystem != keys[j].Ecosystem {
				return keys[i].Ecosystem < keys[j].Ecosystem
			}
			return keys[i].Name < keys[j].Name
		})
		s.CVE, e = loadCVEs(ctx, dir, o.CVEList, keys, o.Network)
		if e != nil {
			s.CVE.Issue = e.Error()
		}
		if o.Network && o.CVEList == "" && (e != nil || s.CVE.CachedOnly) {
			s.RefreshFailures["cvelistV5"] = s.CVE.Checked
		}
	}
	if o.OSV {
		s.OSV = collectOSV(ctx, dir, occs, o.Network)
		if o.Network {
			for key, result := range s.OSV.Results {
				if result.Stale || result.Checked == "" && result.Issue != "" {
					s.RefreshFailures["osv:"+key] = result.Checked
				}
			}
		}
	}
	if o.RPM {
		r := collectRPMUpdates(ctx, dir, occs, o.Network)
		if o.Network {
			for origin, feed := range r.Feeds {
				if feed.Issue != "" {
					s.RefreshFailures[origin] = feed.Checked
				}
			}
		}
		if len(r.Feeds) > 0 || !o.CVE && !o.OSV && !o.Repository {
			s.RPM = r
		}
	}
	return s, nil
}

func Evaluate(doc model.Document, s Snapshot) (Report, error) {
	h, e := inventoryDigest(doc)
	if e != nil {
		return Report{}, e
	}
	if (s.Format != "ravel-advisories-1" && s.Format != "ravel-advisories-2") || s.Inventory != h || (!s.RepositoryEnabled && !s.CVEEnabled && s.OSV == nil && s.RPM == nil) {
		return Report{}, errors.New("incompatible advisory snapshot or different SBOM inventory")
	}
	encoded, e := json.Marshal(s)
	if e != nil {
		return Report{}, e
	}
	r := Report{InventoryDigest: h, SnapshotDigest: digest(encoded), CVERevision: s.CVE.Revision, Repositories: map[string]string{}, Findings: []Finding{}, Issues: []Issue{}}
	r.RefreshFailures = s.RefreshFailures
	if s.RepositoryEnabled {
		r.Sources = append(r.Sources, "github-repository")
	}
	if s.CVEEnabled {
		r.Sources = append(r.Sources, "cvelistV5")
		r.CVERecords = s.CVE.Records
		r.CVECheckedAt = s.CVE.Checked
		r.CVEIndexedClaims = s.CVE.Indexed
	}
	if s.OSV != nil {
		r.Sources = append(r.Sources, "osv")
		r.OSVCheckedAt = map[string]string{}
	}
	for _, i := range doc.Coverage.Issues {
		r.Issues = append(r.Issues, Issue{Component: i.Scope, Source: "inventory", Reason: i.Code, Target: i.Name})
	}
	for _, i := range s.EnrichmentIssues {
		issue := Issue{Component: i.Name, Source: "enrichment", Reason: i.Code}
		if i.Scope != "" {
			issue.Component, issue.Target = i.Scope, i.Name
		}
		r.Issues = append(r.Issues, issue)
	}
	if s.CVE.Issue != "" {
		r.Issues = append(r.Issues, Issue{Source: "cvelistV5", Reason: s.CVE.Issue})
	}
	for name, repo := range s.Repositories {
		r.Repositories[name] = repo.Checked
		if repo.Issue != "" {
			r.Issues = append(r.Issues, Issue{Source: "github:" + name, Reason: repo.Issue})
		}
	}
	byPkg := map[coordinate][]cveClaim{}
	byAdvisory := map[string][]cveClaim{}
	for _, a := range s.CVE.Claims {
		if a.RepositoryAdvisory != "" {
			byAdvisory[a.RepositoryAdvisory] = append(byAdvisory[a.RepositoryAdvisory], a)
			continue
		}
		k := a.Product.key()
		byPkg[k] = append(byPkg[k], a)
	}
	occs, e := inventory(doc, s.Development)
	if e != nil {
		return Report{}, e
	}
	usable := s.CVEEnabled && s.CVE.Records > 0
	if s.RPM != nil {
		r.Sources = append(r.Sources, "rpm-updateinfo")
		r.VendorFeeds = s.RPM.Feeds
		for origin, feed := range s.RPM.Feeds {
			if feed.Issue != "" {
				r.Issues = append(r.Issues, Issue{Source: origin, Reason: feed.Issue})
			}
			usable = usable || feed.Checked != "" && !feed.Unavailable
		}
	}
	for _, repo := range s.Repositories {
		if repo.Checked != "" || len(repo.Advisories) > 0 {
			usable = true
		}
	}
	upstreams := map[string][]model.Development{}
	for _, d := range s.Development {
		if repoName(d.SafeURL) != "" {
			upstreams[d.Occurrence] = append(upstreams[d.Occurrence], d)
		}
	}
	if s.Format == "ravel-advisories-2" {
		r.CoverageByEcosystem = map[string]*SourceCoverage{}
	}
	supportedCount := 0
	for _, c := range occs {
		if s.Format == "ravel-advisories-1" && c.Kind != "package" && !(c.Kind == "application" && legacyEcosystem(c.Key)) {
			continue
		}
		r.Packages++
		coverage := &SourceCoverage{}
		if r.CoverageByEcosystem != nil {
			eco := c.Key.Ecosystem
			if eco == "" {
				eco = "unknown"
			}
			if stored := r.CoverageByEcosystem[eco]; stored != nil {
				coverage = stored
			} else {
				r.CoverageByEcosystem[eco] = coverage
			}
			coverage.Occurrences++
		}
		if !supported(c.Key) || s.Format == "ravel-advisories-1" && !legacyEcosystem(c.Key) {
			coverage.NoSourceCheck++
			r.Issues = append(r.Issues, Issue{Component: c.ID, Source: "identity", Reason: "unsupported ecosystem or missing package coordinate"})
			continue
		}
		// Track overlap per occurrence. One occurrence may contribute to
		// several source columns while another contributes to none.
		before := *coverage
		supportedCount++
		feeds, _ := rpmFeeds(c)
		if s.CVEEnabled && s.CVE.Records > 0 && (s.CVE.Issue == "" || legacyEcosystem(c.Key) && !s.CVE.CachedOnly) {
			coverage.CVEIndexSearched++
		}
		if s.RPM != nil && len(feeds) > 0 && !slices.ContainsFunc(feeds, func(name string) bool { return s.RPM.Feeds[name].Checked == "" || s.RPM.Feeds[name].Issue != "" }) {
			coverage.RPMFeedsChecked++
		}
		if s.RPM != nil && len(feeds) == 0 && !s.CVEEnabled && s.OSV == nil && !s.RepositoryEnabled {
			supportedCount--
		}
		if s.OSV != nil {
			if q, ok := osvCoordinate(c); ok {
				if result, ok := s.OSV.Results[q.key()]; ok && result.Query == q {
					if result.Checked != "" {
						r.OSVCheckedAt[q.key()] = result.Checked
						if result.Issue == "" {
							coverage.OSVChecked++
						}
					}
					usable = usable || result.Checked != "" || len(result.Matches) > 0
				}
			} else if !s.CVEEnabled && !s.RepositoryEnabled && (len(feeds) == 0 || s.RPM == nil) {
				// An excluded private or local distribution is a coverage gap,
				// not an operational outage for an eligible OSV lookup.
				supportedCount--
			}
		}
		if s.RepositoryEnabled {
			checked := false
			for name := range c.Repositories {
				if repo := s.Repositories[name]; repo.Checked != "" && repo.Issue == "" {
					checked = true
				}
				if _, ok := s.Repositories[name]; !ok {
					return Report{}, errors.New("snapshot missing a repository result")
				}
			}
			if checked {
				coverage.RepositoryChecked++
			}
		}
		if *coverage == before {
			coverage.NoSourceCheck++
		}
		f, i := match(c, s, byPkg[c.Key], byAdvisory)
		for j := range f {
			f[j].Upstreams = upstreams[c.ID]
		}
		r.Findings = append(r.Findings, f...)
		r.Issues = append(r.Issues, i...)
	}
	if len(r.Findings) > 0 {
		attachDeployments(doc, r.Findings)
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		return a.ID < b.ID
	})
	slices.SortFunc(r.Issues, func(a, b Issue) int {
		if a.Component != b.Component {
			return strings.Compare(a.Component, b.Component)
		}
		if a.Source != b.Source {
			return strings.Compare(a.Source, b.Source)
		}
		if a.Reason != b.Reason {
			return strings.Compare(a.Reason, b.Reason)
		}
		return strings.Compare(a.Target, b.Target)
	})
	r.Issues = slices.Compact(r.Issues)
	r.Partial = len(r.Issues) > 0 || len(r.RefreshFailures) > 0
	if !usable && supportedCount > 0 {
		return r, errors.New("no usable advisory source for this inventory; see coverage issues")
	}
	return r, nil
}

func Text(r Report) string {
	var b bytes.Buffer
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	if len(r.Findings) != 0 {
		fmt.Fprintln(w, "PACKAGE\tVERSION\tADVISORY\tSEVERITY\tFIXED\tASSESSMENT\tLOCATION")
	}
	for _, f := range r.Findings {
		var fixed []string
		for _, ev := range f.Evidence {
			if ev.Fixed != "" && ev.Status != unaffected {
				fixed = append(fixed, ev.Fixed)
			}
		}
		slices.Sort(fixed)
		places := slices.Clone(f.Locations)
		for _, d := range f.Deployments {
			places = append(places, d.Resource)
		}
		row := []string{f.Name, f.Version, f.ID, f.Severity, strings.Join(slices.Compact(fixed), ", "), f.Status, strings.Join(places, ", ")}
		for i, v := range row {
			row[i] = printable(v)
		}
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	w.Flush()
	fmt.Fprintf(&b, "%d finding(s), %d package occurrence(s), %d upstream repositories, %d coverage issue(s)\n", len(r.Findings), r.Packages, len(r.Repositories), len(r.Issues))
	writeCoverage(&b, r)
	if r.CVERevision != "" {
		fmt.Fprintf(&b, "CVE List revision: %s\n", printable(r.CVERevision))
	}
	for _, source := range slices.Sorted(maps.Keys(r.RefreshFailures)) {
		last := r.RefreshFailures[source]
		if last == "" {
			last = "unknown"
		}
		fmt.Fprintf(&b, "Advisory refresh failed for %s (last successful check: %s)\n", printable(source), printable(last))
	}
	if len(r.Issues) > 0 {
		fmt.Fprintln(&b, "Coverage issues")
	}
	for _, i := range r.Issues {
		fmt.Fprintf(&b, "  %s %s: %s", printable(i.Source), printable(i.Component), printable(i.Reason))
		if i.Target != "" {
			fmt.Fprintf(&b, " (%s)", printable(i.Target))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// WriteReport replaces an existing report atomically. Reports may contain
// private package names and workload identifiers, just like snapshots.
func WriteReport(path string, b []byte) error { return atomicFile(path, b) }

func SaveSnapshot(path string, s Snapshot) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return atomicFile(path, b)
}

func printable(s string) string { q := strconv.Quote(s); return q[1 : len(q)-1] }

func eachIndex(n int, work func(int)) {
	var wg sync.WaitGroup
	jobs := make(chan int)
	for range min(4, n) {
		wg.Go(func() {
			for i := range jobs {
				work(i)
			}
		})
	}
	for i := range n {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}
