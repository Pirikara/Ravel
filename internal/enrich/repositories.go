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

func repositoryIndex(doc *model.Document) (map[string]bool, map[string][]model.Origin) {
	known := map[string]bool{}
	for _, d := range doc.Development {
		known[d.Occurrence] = true
	}
	origins := map[string][]model.Origin{}
	for _, o := range doc.Origins {
		origins[o.Occurrence] = append(origins[o.Occurrence], o)
	}
	return known, origins
}

// InferModuleRepositories runs on ordinary scans without a client or a
// request budget. Avoid indexing inventories without Go module candidates.
func InferModuleRepositories(doc *model.Document) {
	var known map[string]bool
	var origins map[string][]model.Origin
	for _, c := range doc.Components {
		if c.Kind != "module" && c.Kind != "package" {
			continue
		}
		host, _, _ := strings.Cut(c.Name, "/")
		if !strings.HasPrefix(c.PURL, "pkg:golang/") && c.Name != "stdlib" && !strings.EqualFold(host, "github.com") {
			continue
		}
		key := packageKey(c)
		if key.Ecosystem != "golang" {
			continue
		}
		if known == nil {
			known, origins = repositoryIndex(doc)
		}
		if !known[c.ID] && upstream.PublicPackage(key, c, origins[c.ID]) {
			inferModuleRepository(doc, c, key)
		}
	}
}

func inferModuleRepository(doc *model.Document, c model.Component, key upstream.Coordinate) bool {
	if key.Ecosystem != "golang" || len(c.Evidence) == 0 {
		return false
	}
	repo := upstream.CoordinateRepo(key)
	if repo == "" {
		return false
	}
	doc.Development = append(doc.Development, model.Development{Occurrence: c.ID, SafeURL: "https://github.com/" + repo, Status: "inferred_from_module_path", Evidence: c.Evidence[0]})
	return true
}

// Repositories uses the same package lookup policy for scans and saved SBOMs.
// An explicit registry override remains restricted to its matching records.
func Repositories(ctx context.Context, doc model.Document, ecosystem string, opts Options) (model.Document, error) {
	if opts.MaxRequests < 1 || opts.MaxRequests > 10000 {
		return model.Document{}, errors.New("max requests must be between 1 and 10000")
	}
	var toolRegistry string
	for _, r := range registries {
		if ecosystem == r.name {
			if opts.RegistryURL != "" {
				return r.lookup(ctx, doc, opts)
			}
			toolRegistry = r.url
		}
	}
	if ecosystem == "golang" {
		ecosystem = "go"
	}
	if !slices.Contains(strings.Split(Ecosystems, "|"), ecosystem) {
		return model.Document{}, fmt.Errorf("unsupported enrichment ecosystem %q", ecosystem)
	}
	if opts.IncludeTools && toolRegistry == "" || opts.RegistryURL != "" {
		return model.Document{}, errors.New("--include-tools and --registry require a single npm, pypi or rubygems ecosystem")
	}
	budget := &requestBudget{base: http.DefaultTransport}
	if opts.Client != nil && opts.Client.Transport != nil {
		budget.base = opts.Client.Transport
	}
	budget.left.Store(int64(opts.MaxRequests))
	opts.Client = &http.Client{Transport: budget, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	known, origins := repositoryIndex(&doc)
	// A rejected or ambiguous declaration is not an absent declaration.
	blocked := map[string]bool{}
	for _, issue := range doc.Coverage.Issues {
		switch issue.Code {
		case "ambiguous_source", "unsafe_or_invalid_source", "source_unresolved", "registry_url_unresolved",
			"renv_repository_unresolved", "mix_registry_unverified", "purl_source_ambiguous":
			if issue.Name != "" {
				blocked[issue.Name] = true
			}
			if issue.Scope != "" {
				blocked[issue.Scope] = true
			}
		}
	}
	selected := upstream.Normalize(ecosystem, "").Ecosystem
	// A package may occur in several independently scanned projects. Never
	// disclose a known private name through an unattributed sibling.
	noDefault := map[upstream.Coordinate]bool{}
	for _, c := range doc.Components {
		os := origins[c.ID]
		if len(os) == 0 && !blocked[c.ID] && !c.RegistryAmbiguous && c.PURLBasis != "source_ambiguous" && c.PURLBasis != "source_qualified" {
			continue
		}
		key := packageKey(c)
		if blocked[c.ID] || c.RegistryAmbiguous || !upstream.PublicPackage(key, c, os) || !upstream.RecordedRegistry(key, os) {
			noDefault[key] = true
		}
	}
	var pending []model.Component
	for _, c := range doc.Components {
		if known[c.ID] || c.Kind != "package" && c.Kind != "module" {
			continue
		}
		key := packageKey(c)
		if selected != "all" && key.Ecosystem != selected || key.Name == "" || !upstream.PublicPackage(key, c, origins[c.ID]) {
			continue
		}
		if inferModuleRepository(&doc, c, key) {
			continue
		}
		if c.Version == "" || c.RegistryAmbiguous || blocked[c.ID] || len(origins[c.ID]) == 0 && (blocked[c.Name] || blocked[key.Name]) {
			continue
		}
		// Never fall back from a private, conflicting or unrecognised source.
		if len(origins[c.ID]) != 0 && !upstream.RecordedRegistry(key, origins[c.ID]) {
			continue
		}
		if len(origins[c.ID]) == 0 && noDefault[key] {
			continue
		}
		// Public and private scopes share the npm registry hostname.
		if key.Ecosystem == "npm" && strings.HasPrefix(key.Name, "@") {
			continue
		}
		pending = append(pending, c)
	}
	queryReleases(ctx, &doc, pending, origins, opts)
	if opts.IncludeTools {
		now := opts.Now
		if now == nil {
			now = time.Now
		}
		enrichTools(ctx, &doc, ecosystem, toolRegistry, opts.Client, now, max(0, int(budget.left.Load())))
	}
	return doc, nil
}

var errLimit = errors.New("upstream request limit reached")

func metadataRequestFailure(err error) metadataResult {
	if errors.Is(err, errLimit) {
		return metadataResult{Issue: "registry_metadata_request_limit"}
	}
	return metadataResult{Issue: "registry_metadata_unavailable"}
}

// One budget includes archived CRAN lookups and Maven parent requests.
type requestBudget struct {
	base      http.RoundTripper
	left      atomic.Int64
	crateMu   sync.Mutex
	nextCrate time.Time
}

func (b *requestBudget) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if b.left.Add(-1) < 0 {
		return nil, errLimit
	}
	if r.URL.Host == "crates.io" {
		if err := b.waitForCrates(r.Context()); err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.Header.Set("User-Agent", "Ravel (https://github.com/Pirikara/Ravel)")
	}
	return b.base.RoundTrip(r)
}

// Pace the shared crates.io API independently of other registries.
func (b *requestBudget) waitForCrates(ctx context.Context) error {
	b.crateMu.Lock()
	defer b.crateMu.Unlock()
	if delay := time.Until(b.nextCrate); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.nextCrate = time.Now().Add(time.Second)
	return nil
}

var releaseText = regexp.MustCompile(`^[0-9][a-zA-Z0-9._+!~-]*$`)
var mavenRelease = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+!~-]*$`)

type query struct {
	key                        upstream.Coordinate
	url, version, purl         string
	download, digest, platform string
}

func (q query) lookup(ctx context.Context, opts Options) ([]model.Development, string, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	var result metadataResult
	var collector, pointer string
	status := "registry_metadata_candidate"
	switch q.key.Ecosystem {
	case "npm":
		result = fetchNPM(ctx, opts.Client, q.url, q.key.Name, q.version, q.download, now)
		collector, pointer = "npm-registry-api", "/repository"
		if q.download != "" && !result.RedactedTarball {
			status = "registry_metadata"
		}
	case "pypi":
		result = fetchPyPI(ctx, opts.Client, q.url, q.key.Name, q.version, q.digest, now)
		collector, pointer = "pypi-json-api", result.Pointer
		if q.digest != "" {
			status = "registry_metadata"
		}
	case "gem":
		result = fetchRubyGems(ctx, opts.Client, q.url, q.key.Name, q.version, q.platform, now)
		collector, pointer = "rubygems-api", "/metadata/source_code_uri"
		status = "registry_metadata"
	default:
		sources, err := upstream.RegistryProjects(ctx, opts.Client, upstream.Release{Key: q.key, PURL: q.purl}, q.url, q.version)
		for i := range sources {
			sources[i].Status = status
		}
		return sources, "", err
	}
	if result.Issue != "" {
		return nil, result.Issue, nil
	}
	ev := model.Evidence{Collector: collector, InputPath: result.URL, InputDigest: "sha256:" + result.Digest, Pointer: pointer, Method: "registry-metadata", ObservedAt: result.ObservedAt}
	return []model.Development{{SafeURL: result.Source, Status: status, Evidence: ev}}, "", nil
}

func queryReleases(ctx context.Context, doc *model.Document, pending []model.Component, origins map[string][]model.Origin, opts Options) {
	type job struct {
		query
		ids     []string
		sources []model.Development
		issue   string
		err     error
	}
	var jobs []*job
	byQuery := map[query]*job{}
	for _, c := range pending {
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
		q := query{key: k, version: version}
		switch k.Ecosystem {
		case "npm":
			if !npmNamePart.MatchString(k.Name) || !npmVersionPart.MatchString(version) {
				continue
			}
			q.url = "https://registry.npmjs.org"
			for _, o := range origins[c.ID] {
				if o.Kind == "download_url" {
					if q.download != "" && q.download != o.SafeURL {
						q.url = ""
						break
					}
					q.download = o.SafeURL
				}
			}
		case "pypi":
			if !pythonProjectName.MatchString(k.Name) || !pythonVersionPath.MatchString(version) {
				continue
			}
			q.url = "https://pypi.org"
			q.digest = singleSHA256(c.Hashes)
			if q.digest == "" && pythonLockComponent(c) {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "registry_metadata_artifact_unverified", Name: c.Name, Scope: c.ID})
			}
		case "gem":
			q.platform = c.Platform
			if q.platform == "" {
				q.platform = "ruby"
			}
			if !gemPathPart.MatchString(k.Name) || !gemPathPart.MatchString(version) || !gemPathPart.MatchString(q.platform) || len(q.platform) > 128 {
				continue
			}
			q.url = "https://rubygems.org"
		default:
			q.url, q.version = upstream.RegistryEndpoint(k, version)
			if k.Ecosystem == "julia" {
				q.purl = c.PURL
			}
		}
		if q.url == "" {
			continue
		}
		j := byQuery[q]
		if j == nil {
			if len(jobs) >= opts.MaxRequests {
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
				j.sources, j.issue, j.err = j.lookup(ctx, opts)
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
				if j.issue != "" {
					code = j.issue
				} else if errors.Is(j.err, errLimit) {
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
				// A single query may cover both declared and inferred occurrences.
				// Keep the distinction even when the returned release matches.
				if len(origins[id]) == 0 {
					source.Status = "inferred_from_default_registry"
				}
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
