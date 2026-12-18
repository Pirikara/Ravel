package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type diffTransport func(*http.Request) (*http.Response, error)

func (f diffTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestPullRequestURLs(t *testing.T) {
	for _, s := range []string{"", "/", "/files?diff=split#x", "/commits", "/checks"} {
		repo, n, err := parsePullRequest("https://github.com/owner/my.repo/pull/123" + s)
		if err != nil || repo != "owner/my.repo" || n != "123" {
			t.Errorf("%s: %q %q %v", s, repo, n, err)
		}
	}
	for _, u := range []string{"http://github.com/org/proj/pull/1", "https://other.test/org/proj/pull/3", "https://user@github.com/org/proj/pull/2", "https://github.com/org/../pull/4", "https://github.com/org/proj/pull/0", "https://github.com/org/proj/pull/1/extra", "https://github.com/org%2Fproj/pull/1"} {
		if _, _, err := parsePullRequest(u); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}

func TestPullRequestNumberUsesOrigin(t *testing.T) {
	dir, _ := testGitRepository(t)
	t.Chdir(dir)
	testGit(t, dir, "remote", "add", "origin", "git@github.com:owner/my.repo.git")
	for _, origin := range []string{"git@github.com:owner/my.repo.git", "ssh://git@github.com/owner/my.repo.git", "https://github.com/owner/my.repo", "https://github.com/owner/my.repo.git/"} {
		testGit(t, dir, "remote", "set-url", "origin", origin)
		url, err := pullRequestFromOrigin("7")
		if err != nil || url != "https://github.com/owner/my.repo/pull/7" {
			t.Errorf("%q: %s %v", origin, url, err)
		}
	}
	testGit(t, dir, "remote", "set-url", "origin", "git@example.org:owner/my.repo.git")
	if _, err := pullRequestFromOrigin("7"); err == nil {
		t.Fatal("accepted non-GitHub origin")
	}
}

func TestPullRequestPinsCommitPair(t *testing.T) {
	// A contributor branch can advance between API calls. Fetch by SHA from
	// the base repository even if the pull request came from a fork.
	base, head, common := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	t.Setenv("RAVEL_GITHUB_TOKEN", "test-token")
	calls := 0
	client := &http.Client{Transport: diffTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "GET" || req.URL.Host != "api.github.com" || req.Header.Get("Authorization") != "Bearer test-token" {
			t.Fatalf("unexpected request %s", req.URL)
		}
		var body string
		switch req.URL.RequestURI() {
		case "/repos/org/project/pulls/123":
			body = fmt.Sprintf(`{"base":{"sha":"%s"},"head":{"sha":"%s","ref":"topic","repo":{"full_name":"fork/project"}}}`, base, head)
		case "/repos/org/project/compare/" + base + "..." + head + "?per_page=1":
			body = fmt.Sprintf(`{"merge_base_commit":{"sha":"%s"}}`, common)
		default:
			t.Fatalf("unexpected URL %s", req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	c, err := githubComparison(client, "org/project", "123")
	if err != nil || calls != 2 || c.repository != "https://github.com/org/project.git" || c.revisions.MergeBase != common || c.revisions.Head != head || c.revisions.Base != base {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestPullRequestRejectsIncompleteResponses(t *testing.T) {
	t.Setenv("RAVEL_GITHUB_TOKEN", "")
	commit := strings.Repeat("a", 40)
	for _, tc := range []struct {
		status int
		body   string
	}{
		{404, "not found"}, {403, "rate limited"}, {200, "{"}, {200, `{"head":{"sha":"not-a-commit"}}`},
		{200, fmt.Sprintf(`{"base":{"sha":"%s"},"head":{"sha":"%s"}}`, commit, commit)},
	} {
		client := &http.Client{Transport: diffTransport(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		if _, err := githubComparison(client, "org/project", "1"); err == nil {
			t.Fatal("accepted incomplete comparison")
		}
	}
}

func TestDiffGitUsage(t *testing.T) {
	for _, args := range [][]string{{"--pr", "0"}, {"--pr", "-1"}, {"--pr", "3", "x...y"}, {"HEAD..."}, {"...HEAD"}, {"a...b...c"}, {"--network", "deny", "https://github.com/owner/project/pull/3"}, {"--pr", "123", "--network", "deny"}, {"a...b", "--format", "xml"}} {
		if code := runDiff(args); code != 2 {
			t.Errorf("%v: exit=%d", args, code)
		}
	}
}

func TestLocalComparisonIgnoresGitHookPaths(t *testing.T) {
	dir, sha := testGitRepository(t)
	t.Chdir(dir)
	t.Setenv("GIT_DIR", t.TempDir())
	t.Setenv("GIT_WORK_TREE", t.TempDir())
	t.Setenv("GIT_INDEX_FILE", t.TempDir()+"/index")
	c, err := localComparison("HEAD", "HEAD")
	if err != nil || c.revisions.MergeBase != sha {
		t.Fatalf("wrong worktree: %+v %v", c, err)
	}
	d, err := c.compare()
	if err != nil || len(d.BeforeCoverage.Inputs) == 0 || len(d.ChangedComponents) != 0 {
		t.Fatalf("checkout: %v %+v", err, d)
	}
}
