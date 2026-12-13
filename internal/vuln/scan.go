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
	"text/tabwriter"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
)

type Snapshot struct {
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
	Network, Repository, CVE, OSV bool
	CacheDir, CVEList             string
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
	s := Snapshot{Format: "ravel-advisories-1", Inventory: hash, RepositoryEnabled: o.Repository, CVEEnabled: o.CVE, Development: doc.Development, Repositories: map[string]repository{}}
	if o.Repository && o.Network {
		s.Development, s.EnrichmentIssues, e = enrichMissing(ctx, doc)
		if e != nil {
			return s, e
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
		for _, r := range names {
			s.Repositories[r] = g.load(ctx, r, o.Network)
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
	}
	if o.OSV {
		s.OSV = collectOSV(ctx, dir, occs, o.Network)
	}
	return s, nil
}

func Evaluate(doc model.Document, s Snapshot) (Report, error) {
	h, e := inventoryDigest(doc)
	if e != nil {
		return Report{}, e
	}
	if s.Format != "ravel-advisories-1" || s.Inventory != h || (!s.RepositoryEnabled && !s.CVEEnabled && s.OSV == nil) {
		return Report{}, errors.New("incompatible advisory snapshot or different SBOM inventory")
	}
	encoded, e := json.Marshal(s)
	if e != nil {
		return Report{}, e
	}
	r := Report{InventoryDigest: h, SnapshotDigest: digest(encoded), CVERevision: s.CVE.Revision, Repositories: map[string]string{}, Findings: []Finding{}, Issues: []Issue{}}
	if s.RepositoryEnabled {
		r.Sources = append(r.Sources, "github-repository")
	}
	if s.CVEEnabled {
		r.Sources = append(r.Sources, "cvelistV5")
		r.CVERecords = s.CVE.Records
		r.CVEIndexedClaims = s.CVE.Indexed
	}
	if s.OSV != nil {
		r.Sources = append(r.Sources, "osv")
		r.OSVCheckedAt = map[string]string{}
	}
	for _, i := range doc.Coverage.Issues {
		r.Issues = append(r.Issues, Issue{i.Scope, "inventory", i.Code})
	}
	for _, i := range s.EnrichmentIssues {
		r.Issues = append(r.Issues, Issue{i.Name, "enrichment", i.Code})
	}
	if s.CVE.Issue != "" {
		r.Issues = append(r.Issues, Issue{"", "cvelistV5", s.CVE.Issue})
	}
	for name, repo := range s.Repositories {
		r.Repositories[name] = repo.Checked
		if repo.Issue != "" {
			r.Issues = append(r.Issues, Issue{"", "github:" + name, repo.Issue})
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
	supportedCount := 0
	for _, c := range occs {
		r.Packages++
		if !supported(c.Key) {
			r.Issues = append(r.Issues, Issue{c.ID, "identity", "unsupported ecosystem or missing package coordinate"})
			continue
		}
		supportedCount++
		if s.OSV != nil {
			if q, ok := osvCoordinate(c); ok {
				if result, ok := s.OSV.Results[q.key()]; ok && result.Query == q {
					if result.Checked != "" {
						r.OSVCheckedAt[q.key()] = result.Checked
					}
					usable = usable || result.Checked != "" || len(result.Matches) > 0
				}
			} else if !s.CVEEnabled && !s.RepositoryEnabled {
				// An excluded private or local distribution is a coverage gap,
				// not an operational outage for an eligible OSV lookup.
				supportedCount--
			}
		}
		if s.RepositoryEnabled {
			for name := range c.Repositories {
				if _, ok := s.Repositories[name]; !ok {
					return Report{}, errors.New("snapshot missing a repository result")
				}
			}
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
		return strings.Compare(a.Reason, b.Reason)
	})
	r.Issues = slices.Compact(r.Issues)
	r.Partial = len(r.Issues) > 0
	if !usable && supportedCount > 0 {
		return r, errors.New("no usable advisory source for this inventory; see coverage issues")
	}
	return r, nil
}

func Text(r Report) string {
	var b bytes.Buffer
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PACKAGE\tVERSION\tADVISORY\tSEVERITY\tFIXED\tASSESSMENT\tLOCATION")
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
	if r.CVERevision != "" {
		fmt.Fprintf(&b, "CVE List revision: %s\n", printable(r.CVERevision))
	}
	for _, i := range r.Issues {
		fmt.Fprintf(&b, "  %s %s: %s\n", printable(i.Source), printable(i.Component), printable(i.Reason))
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
