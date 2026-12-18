package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/report"
)

type gitComparison struct {
	scheme, repository string
	revisions          report.Revisions
}

var githubPullPath = regexp.MustCompile(`^/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+)/pull/([1-9][0-9]*)(?:/files|/commits|/checks)?/?$`)
var githubOrigin = regexp.MustCompile(`^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)
var prNumber = regexp.MustCompile(`^[1-9][0-9]*$`)

func pullRequestFromOrigin(number string) (string, error) {
	origin, err := gitOutput(".", "remote", "get-url", "origin")
	m := githubOrigin.FindStringSubmatch(origin)
	if err != nil || m == nil {
		return "", errors.New("--pr requires a GitHub origin in the current repository; pass the full pull request URL instead")
	}
	return "https://github.com/" + m[2] + "/" + m[3] + "/pull/" + number, nil
}

func parsePullRequest(input string) (string, string, error) {
	u, err := url.Parse(input)
	if err == nil && u.Scheme == "https" && u.Host == "github.com" && u.User == nil && u.RawPath == "" {
		m := githubPullPath.FindStringSubmatch(u.Path)
		if m != nil && m[2] != "." && m[2] != ".." {
			return m[1] + "/" + m[2], m[3], nil
		}
	}
	return "", "", errors.New("expected https://github.com/OWNER/REPO/pull/NUMBER or BASE...HEAD")
}

func githubDiffRequest(client *http.Client, path string, result any) error {
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if token := os.Getenv("RAVEL_GITHUB_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("GitHub API request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API returned HTTP %d; check the PR, access and API limits (RAVEL_GITHUB_TOKEN)", res.StatusCode)
	}
	const maxResponse = 16 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse || json.Unmarshal(data, result) != nil {
		return errors.New("invalid or oversized GitHub response")
	}
	return nil
}

type githubRevision struct {
	SHA string `json:"sha"`
}

func githubComparison(client *http.Client, repo, number string) (gitComparison, error) {
	var pr struct{ Base, Head githubRevision }
	if err := githubDiffRequest(client, repo+"/pulls/"+number, &pr); err != nil {
		return gitComparison{}, err
	}
	if !gitCommitID.MatchString(pr.Base.SHA) || !gitCommitID.MatchString(pr.Head.SHA) {
		return gitComparison{}, errors.New("GitHub did not return valid base and head commits")
	}
	// Compare immutable SHAs, even if the contributor pushes again during the scan.
	var cmp struct {
		MergeBase githubRevision `json:"merge_base_commit"`
	}
	if err := githubDiffRequest(client, repo+"/compare/"+pr.Base.SHA+"..."+pr.Head.SHA+"?per_page=1", &cmp); err != nil {
		return gitComparison{}, err
	}
	if !gitCommitID.MatchString(cmp.MergeBase.SHA) {
		return gitComparison{}, errors.New("GitHub did not return a merge base")
	}
	return gitComparison{scheme: "https", repository: "https://github.com/" + repo + ".git", revisions: report.Revisions{
		PullRequest: "https://github.com/" + repo + "/pull/" + number, Base: pr.Base.SHA, Head: pr.Head.SHA, MergeBase: cmp.MergeBase.SHA,
	}}, nil
}

func localComparison(base, head string) (gitComparison, error) {
	root, err := gitOutput(".", "rev-parse", "--show-toplevel")
	if err != nil || !filepath.IsAbs(root) {
		return gitComparison{}, errors.New("BASE...HEAD requires a local Git working tree")
	}
	resolve := func(ref string) (string, error) {
		sha, err := gitOutput(root, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
		if err != nil || !gitCommitID.MatchString(sha) {
			return "", fmt.Errorf("cannot resolve local Git revision %q", ref)
		}
		return sha, nil
	}
	left, err := resolve(base)
	if err != nil {
		return gitComparison{}, err
	}
	right, err := resolve(head)
	if err != nil {
		return gitComparison{}, err
	}
	common, err := gitOutput(root, "merge-base", "--all", left, right)
	if err != nil || !gitCommitID.MatchString(common) {
		return gitComparison{}, errors.New("no unique merge base; check the history and shallow clone depth")
	}
	return gitComparison{scheme: "file", repository: root, revisions: report.Revisions{Base: left, Head: right, MergeBase: common}}, nil
}

func (c gitComparison) scan(root, commit string) (model.Document, error) {
	var doc model.Document
	// Each scan starts from an empty directory. Use the same path for both
	// sides so collectors never observe unrelated temporary directory names.
	work := filepath.Join(root, "snapshot")
	if err := os.Mkdir(work, 0o700); err != nil {
		return doc, err
	}
	defer os.RemoveAll(work)
	checkout, _, err := checkoutGitRevision(work, c.scheme, c.repository, commit)
	if err != nil {
		return doc, err
	}
	pointers, limited, err := gitLFSPointerPaths(checkout)
	if err != nil {
		return doc, err
	}
	opts := documentOptions{result: &doc, gitDiff: true, Operation: "scan"}
	if code := runScanAll(checkout, "ravel-json", "-", "", false, true, false, false, false, false, opts); code != 0 {
		return doc, fmt.Errorf("static scan failed for commit %s", commit)
	}
	addGitCoverage(&doc, checkout, false, pointers, limited)
	rewriteGitPaths(&doc, checkout, ".")
	return doc, nil
}

func (c gitComparison) compare() (report.Diff, error) {
	root, err := os.MkdirTemp("", "ravel-diff-")
	if err != nil {
		return report.Diff{}, err
	}
	defer os.RemoveAll(root)
	before, err := c.scan(root, c.revisions.MergeBase)
	if err != nil {
		return report.Diff{}, fmt.Errorf("merge base: %w", err)
	}
	after, err := c.scan(root, c.revisions.Head)
	if err != nil {
		return report.Diff{}, fmt.Errorf("head: %w", err)
	}
	return report.CompareRevisions(before, after, c.revisions), nil
}

func runGitDiff(target, pr, network, format string) int {
	var comparison gitComparison
	var err error
	if pr == "" && !strings.Contains(target, "://") && strings.Contains(target, "...") {
		base, head, _ := strings.Cut(target, "...")
		if base == "" || head == "" || strings.Contains(head, "...") || strings.HasPrefix(head, "-") {
			fmt.Fprintln(os.Stderr, "ravel: expected BASE...HEAD")
			return 2
		}
		comparison, err = localComparison(base, head)
	} else {
		if network == "deny" {
			fmt.Fprintln(os.Stderr, "ravel: GitHub PR comparison requires network access")
			return 2
		}
		if pr != "" {
			target, err = pullRequestFromOrigin(pr)
			if err != nil {
				fmt.Fprintln(os.Stderr, "ravel:", err)
				return 1
			}
		}
		repo, n, parseErr := parsePullRequest(target)
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, "ravel:", parseErr)
			return 2
		}
		client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		comparison, err = githubComparison(client, repo, n)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	diff, err := comparison.compare()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	return writeDiff(diff, format)
}
