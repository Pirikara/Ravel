package enrich

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/upstream"
)

const Ecosystems = "all|npm|pypi|rubygems|go|cargo|nuget|maven|composer|pub|hex|julia|hackage|cran|cocoapods"

type registry struct {
	name, url string
	lookup    func(context.Context, model.Document, Options) (model.Document, error)
}

var registries = []registry{
	{"npm", "https://registry.npmjs.org", NPM},
	{"pypi", "https://pypi.org", PyPI},
	{"rubygems", "https://rubygems.org", RubyGems},
}

// Repositories preserves the existing single-registry modes and their artifact
// checks. Multi-ecosystem scans only use built-in public endpoints.
func Repositories(ctx context.Context, doc model.Document, ecosystem string, opts Options) (model.Document, error) {
	if opts.MaxRequests < 1 || opts.MaxRequests > 10000 {
		return model.Document{}, errors.New("max requests must be between 1 and 10000")
	}
	for _, r := range registries {
		if ecosystem == r.name {
			if opts.RegistryURL == "" {
				opts.RegistryURL = r.url
			}
			return r.lookup(ctx, doc, opts)
		}
	}
	if ecosystem == "golang" {
		ecosystem = "go"
	}
	if !slices.Contains(strings.Split(Ecosystems, "|"), ecosystem) {
		return model.Document{}, fmt.Errorf("unsupported enrichment ecosystem %q", ecosystem)
	}
	if opts.IncludeTools || opts.RegistryURL != "" {
		return model.Document{}, errors.New("--include-tools and --registry require a single npm, pypi or rubygems ecosystem")
	}
	budget := &requestBudget{base: http.DefaultTransport}
	if opts.Client != nil && opts.Client.Transport != nil {
		budget.base = opts.Client.Transport
	}
	budget.left.Store(int64(opts.MaxRequests))
	opts.Client = &http.Client{Transport: budget, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	known := map[string]bool{}
	for _, d := range doc.Development {
		known[d.Occurrence] = true
	}
	origins := map[string][]model.Origin{}
	for _, o := range doc.Origins {
		origins[o.Occurrence] = append(origins[o.Occurrence], o)
	}
	selected := upstream.Normalize(ecosystem, "").Ecosystem
	var pending []model.Component
	for _, c := range doc.Components {
		if known[c.ID] || c.Kind != "package" && c.Kind != "module" {
			continue
		}
		key := packageKey(c)
		if selected != "all" && key.Ecosystem != selected || key.Name == "" || !upstream.PublicPackage(key, c, origins[c.ID]) {
			continue
		}
		if key.Ecosystem == "golang" && len(c.Evidence) > 0 {
			if repo := upstream.CoordinateRepo(key); repo != "" {
				doc.Development = append(doc.Development, model.Development{Occurrence: c.ID, SafeURL: "https://github.com/" + repo, Status: "inferred_from_module_path", Evidence: c.Evidence[0]})
				continue
			}
		}
		if c.Version != "" {
			pending = append(pending, c)
		}
	}
	if selected == "all" {
		// Keep the stronger tarball, hash and platform checks where they apply.
		// Never downgrade a contradictory registry response to a name-only match.
		for _, r := range registries {
			sub := model.Document{}
			for _, c := range pending {
				if packageKey(c).Ecosystem != upstream.Normalize(r.name, "").Ecosystem {
					continue
				}
				sub.Components = append(sub.Components, c)
				sub.Origins = append(sub.Origins, origins[c.ID]...)
			}
			if len(sub.Components) == 0 || budget.left.Load() <= 0 {
				continue
			}
			local := opts
			local.MaxRequests = int(budget.left.Load())
			local.RegistryURL = r.url
			got, err := r.lookup(ctx, sub, local)
			if err != nil {
				return model.Document{}, err
			}
			for _, d := range got.Development {
				known[d.Occurrence] = true
			}
			for _, i := range got.Coverage.Issues {
				if i.Scope != "" {
					known[i.Scope] = true
				}
			}
			doc.Development = append(doc.Development, got.Development...)
			doc.Coverage.Issues = append(doc.Coverage.Issues, got.Coverage.Issues...)
		}
	}
	queryReleases(ctx, &doc, pending, known, opts.Client, int(budget.left.Load()))
	return doc, nil
}

var errLimit = errors.New("upstream request limit reached")

// One budget includes the live and archived CRAN requests.
type requestBudget struct {
	base http.RoundTripper
	left atomic.Int64
}

func (b *requestBudget) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if b.left.Add(-1) < 0 {
		return nil, errLimit
	}
	return b.base.RoundTrip(r)
}

var releaseText = regexp.MustCompile(`^[0-9][a-zA-Z0-9._+!~-]*$`)
var mavenRelease = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+!~-]*$`)

func queryReleases(ctx context.Context, doc *model.Document, pending []model.Component, known map[string]bool, client *http.Client, limit int) {
	type query struct {
		key                upstream.Coordinate
		url, version, purl string
	}
	type job struct {
		query
		ids     []string
		sources []model.Development
		err     error
	}
	var jobs []*job
	byQuery := map[query]*job{}
	for _, c := range pending {
		if known[c.ID] {
			continue
		}
		k := packageKey(c)
		version := c.Version
		pattern := releaseText
		switch k.Ecosystem {
		case "golang", "cargo", "npm", "pub", "hex", "composer", "julia":
			version = strings.TrimPrefix(version, "v")
		case "maven":
			pattern = mavenRelease
			upper := strings.ToUpper(version)
			if upper == "LATEST" || upper == "RELEASE" || upper == "SNAPSHOT" || strings.HasSuffix(upper, "-SNAPSHOT") {
				continue
			}
		case "pypi":
			if strings.Contains(version, "+") {
				continue
			}
		}
		if len(k.Name) > 512 || len(version) > 128 || !pattern.MatchString(version) {
			continue
		}
		endpoint, v := upstream.Endpoint(k, version)
		if endpoint == "" {
			continue
		}
		q := query{key: k, url: endpoint, version: v}
		if k.Ecosystem == "julia" {
			q.purl = c.PURL
		}
		j := byQuery[q]
		if j == nil {
			if len(jobs) >= limit {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "registry_metadata_request_limit", Name: c.Name, Scope: c.ID})
				continue
			}
			j = &job{query: q}
			jobs = append(jobs, j)
			byQuery[q] = j
		}
		j.ids = append(j.ids, c.ID)
	}
	queue := make(chan *job)
	var wg sync.WaitGroup
	for range min(len(jobs), 6) {
		wg.Go(func() {
			for j := range queue {
				j.sources, j.err = upstream.Projects(ctx, client, upstream.Release{Key: j.key, PURL: j.purl}, j.url, j.version)
			}
		})
	}
	for _, j := range jobs {
		queue <- j
	}
	close(queue)
	wg.Wait()
	for _, j := range jobs {
		for _, id := range j.ids {
			if len(j.sources) == 0 {
				code := "development_source_unavailable"
				if errors.Is(j.err, errLimit) {
					code = "registry_metadata_request_limit"
				} else if j.err != nil {
					code = "upstream_metadata_unavailable"
				}
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: j.key.Name, Scope: id})
				continue
			}
			seen := map[[2]string]bool{}
			for _, source := range j.sources {
				key := [2]string{source.SafeURL, source.Directory}
				if seen[key] {
					continue
				}
				seen[key] = true
				source.Occurrence = id
				source.Status = "registry_metadata_candidate"
				doc.Development = append(doc.Development, source)
			}
		}
	}
}

func packageKey(c model.Component) upstream.Coordinate {
	k := upstream.ComponentKey(c)
	if k.Ecosystem == "" && strings.Count(c.Name, ":") == 1 && slices.ContainsFunc(c.Evidence, func(e model.Evidence) bool { return e.Collector == "maven-tree" }) {
		return upstream.Normalize("maven", c.Name)
	}
	return k
}
