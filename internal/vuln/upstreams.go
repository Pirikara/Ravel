package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/upstream"
)

// A failed lookup cannot retire a previously observed repository for the same
// inventory occurrence. A successful lookup that omits or replaces it can.
func restoreUpstreams(path string, s *Snapshot) []model.Development {
	failed := false
	for _, issue := range s.EnrichmentIssues {
		switch issue.Code {
		case "registry_metadata_unavailable":
			s.RefreshFailures["registry-metadata:"+issue.Scope] = ""
		case "upstream_metadata_unavailable":
			s.RefreshFailures["version-metadata:"+issue.Scope] = ""
		default:
			continue
		}
		failed = true
	}
	if !failed {
		return nil
	}
	var previous, restored []model.Development
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &previous) != nil {
		return nil
	}
	for _, d := range previous {
		if d.Status != "registry_metadata" || repoName(d.SafeURL) == "" {
			continue
		}
		key := "registry-metadata:" + d.Occurrence
		if d.Evidence.Collector == "version-upstream" || d.Evidence.Collector == "packagist-version" {
			key = "version-metadata:" + d.Occurrence
		}
		if last, failed := s.RefreshFailures[key]; failed {
			restored = append(restored, d)
			s.RefreshFailures[key] = max(last, d.Evidence.ObservedAt)
		}
	}
	return restored
}

func projectEndpoint(c occurrence) (string, string) {
	v, ok := releaseVersion(c.Key, c.Version)
	if !ok {
		return "", ""
	}
	return upstream.Endpoint(upstream.Coordinate(c.Key), v)
}

func versionProjects(ctx context.Context, client *http.Client, c occurrence, endpoint, v string) ([]model.Development, error) {
	return upstream.Projects(ctx, client, upstream.Release{GitHubOnly: true, Key: upstream.Coordinate(c.Key), PURL: c.PURL, Commit: c.Commit, Repositories: c.Repositories}, endpoint, v)
}

func enrichVersionProjects(ctx context.Context, doc model.Document, development []model.Development, composerOnly bool) ([]model.Development, []model.Issue, error) {
	occs, err := inventory(doc, development)
	if err != nil {
		return nil, nil, err
	}
	type lookup struct {
		c        occurrence
		url, v   string
		ids      []string
		projects []model.Development
		err      error
	}
	var jobs []lookup
	indices := map[[5]string]int{}
	var issues []model.Issue
	for _, c := range occs {
		verifyComposer := c.Key.Ecosystem == "composer" && c.Commit != "" && (c.IdentityIssue == "source-qualified package" || c.IdentityIssue == "VCS or local distribution")
		if c.Kind != "package" || !verifyComposer && (composerOnly || c.IdentityIssue != "" || len(c.Repositories) > 0) {
			continue
		}
		endpoint, v := projectEndpoint(c)
		if endpoint == "" {
			continue
		}
		key := [5]string{endpoint, v, c.Commit, "", c.PURL}
		for repo := range c.Repositories {
			key[3] = repo
		}
		i, exists := indices[key]
		if !exists {
			if len(jobs) >= 1000 {
				issues = append(issues, model.Issue{Code: "registry_metadata_request_limit", Name: c.Name})
				continue
			}
			i = len(jobs)
			indices[key] = i
			jobs = append(jobs, lookup{c: c, url: endpoint, v: v})
		}
		jobs[i].ids = append(jobs[i].ids, c.ID)
	}
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	eachIndex(len(jobs), func(i int) { j := &jobs[i]; j.projects, j.err = versionProjects(ctx, client, j.c, j.url, j.v) })
	for _, j := range jobs {
		for _, id := range j.ids {
			if j.err != nil {
				issues = append(issues, model.Issue{Code: "upstream_metadata_unavailable", Name: j.c.Name, Scope: id})
				continue
			}
			for _, d := range j.projects {
				d.Occurrence = id
				development = append(development, d)
			}
		}
	}
	return development, issues, nil
}

func recordedRepositories(doc model.Document) []model.Development {
	out := slices.Clone(doc.Development)
	type link struct{ id, url string }
	seen := map[link]bool{}
	for _, d := range out {
		seen[link{d.Occurrence, repoName(d.SafeURL)}] = true
	}
	for _, o := range doc.Origins {
		repo := repoName(o.SafeURL)
		key := link{o.Occurrence, repo}
		if o.Kind != "vcs" || repo == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, model.Development{Occurrence: o.Occurrence, SafeURL: o.SafeURL, Status: o.Status, Evidence: o.Evidence})
	}
	return out
}
