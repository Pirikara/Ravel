package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type releaseAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

var baselineName = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_all_CVEs_at_midnight\.zip(?:\.zip)?$`)
var deltaName = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_delta_CVEs_at_\d{4}Z\.zip$`)
var sha256Digest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
var releaseTag = regexp.MustCompile(`^cve_(\d{4}-\d{2}-\d{2})_(\d{4})Z$`)

func indexFilename(cache, digest string) string {
	return filepath.Join(cache, "cve-index-v3-"+strings.TrimPrefix(digest, "sha256:")+".sqlite")
}

func getRelease(ctx context.Context) (string, releaseAsset, releaseAsset, error) {
	var base, delta releaseAsset
	var release struct {
		Tag    string         `json:"tag_name"`
		Assets []releaseAsset `json:"assets"`
	}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest", nil)
	if e != nil {
		return "", base, delta, e
	}
	client := &http.Client{Timeout: 20 * time.Second}
	res, e := client.Do(req)
	if e != nil {
		return "", base, delta, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", base, delta, fmt.Errorf("CVE release API HTTP %d", res.StatusCode)
	}
	b, e := readBounded(res.Body, 1<<20)
	if e != nil {
		return "", base, delta, e
	}
	if e = json.Unmarshal(b, &release); e != nil {
		return "", base, delta, e
	}
	tag := releaseTag.FindStringSubmatch(release.Tag)
	if tag == nil {
		return "", base, delta, errors.New("unrecognized CVE release tag")
	}
	for _, a := range release.Assets {
		switch {
		case baselineName.MatchString(a.Name) && strings.HasPrefix(a.Name, tag[1]+"_"):
			base = a
		case deltaName.MatchString(a.Name) && a.Name == tag[1]+"_delta_CVEs_at_"+tag[2]+"Z.zip":
			delta = a
		}
	}
	if base.Name == "" || delta.Name == "" && tag[2] != "0000" {
		return "", base, delta, errors.New("incomplete CVE release assets")
	}
	return release.Tag, base, delta, nil
}

func assetIndex(ctx context.Context, cache, tag string, a releaseAsset, delta bool) (string, error) {
	if !sha256Digest.MatchString(a.Digest) || a.Size <= 0 || a.Size > 2<<30 || a.URL != "https://github.com/CVEProject/cvelistV5/releases/download/"+tag+"/"+a.Name {
		return "", errors.New("invalid CVE release metadata")
	}
	index := indexFilename(cache, a.Digest)
	if fi, e := os.Stat(index); e == nil && fi.Mode().IsRegular() {
		return index, nil
	}
	f, e := os.CreateTemp(cache, "download-*.zip")
	if e != nil {
		return "", e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	req, e := http.NewRequestWithContext(ctx, "GET", a.URL, nil)
	if e != nil {
		return "", e
	}
	res, e := http.DefaultClient.Do(req)
	if e != nil {
		return "", e
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(res.Body, a.Size+1))
	res.Body.Close()
	if err != nil {
		return "", err
	}
	if res.StatusCode != 200 || n != a.Size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != a.Digest {
		return "", fmt.Errorf("CVE asset %s failed download verification (HTTP %d)", a.Name, res.StatusCode)
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	tmp, e := os.CreateTemp(cache, "build-*.sqlite")
	if e != nil {
		return "", e
	}
	defer os.Remove(tmp.Name())
	if e = tmp.Close(); e != nil {
		return "", e
	}
	if e = buildIndex(ctx, tmp.Name(), localRecords(f.Name(), cache), delta); e != nil {
		return "", e
	}
	if e = os.Rename(tmp.Name(), index); e != nil {
		if _, statErr := os.Stat(index); statErr != nil {
			return "", e
		}
	}
	return index, nil
}

type cveRelease struct {
	Tag         string
	Base, Delta releaseAsset
	Checked     string `json:"checkedAt,omitempty"`
}

func (v cveRelease) selectPackages(ctx context.Context, cache string, keys []coordinate, online bool) (cveSource, error) {
	legacy := false
	repositoryLinks := true
	indexPath := func(a releaseAsset, delta bool) (string, error) {
		if online {
			return assetIndex(ctx, cache, v.Tag, a, delta)
		}
		if !sha256Digest.MatchString(a.Digest) {
			return "", errors.New("invalid cached CVE revision")
		}
		current := indexFilename(cache, a.Digest)
		if _, err := os.Stat(current); errors.Is(err, os.ErrNotExist) {
			for _, v := range []string{"v2", "v1"} {
				old := filepath.Join(cache, "cve-index-"+v+"-"+strings.TrimPrefix(a.Digest, "sha256:")+".sqlite")
				if _, err := os.Stat(old); err == nil {
					legacy = true
					repositoryLinks = repositoryLinks && v != "v1"
					return old, nil
				}
			}
		}
		return current, nil
	}
	base, err := indexPath(v.Base, false)
	if err != nil {
		return cveSource{}, err
	}
	var delta string
	if v.Delta.Name != "" {
		delta, err = indexPath(v.Delta, true)
		if err != nil {
			return cveSource{}, err
		}
	}
	r, err := selectClaims(ctx, base, delta, keys)
	if err != nil {
		return cveSource{}, err
	}
	r.Revision = v.Tag + " " + strings.TrimSpace(v.Base.Digest+" "+v.Delta.Digest)
	r.RepositoryLinks = repositoryLinks
	if legacy && slices.ContainsFunc(keys, func(k coordinate) bool { return !legacyEcosystem(k) && k.Ecosystem != advisoryIndex }) {
		r.Issue = "cached CVE index covers npm and PyPI only; refresh online or supply --cve-list"
	}
	return r, nil
}

func loadCVEs(ctx context.Context, cache, local string, keys []coordinate, online bool) (cveSource, error) {
	if local != "" {
		tmp, e := os.CreateTemp(cache, "local-*.sqlite")
		if e != nil {
			return cveSource{}, e
		}
		defer os.Remove(tmp.Name())
		if e = tmp.Close(); e != nil {
			return cveSource{}, e
		}
		// Fingerprint the local records consumed, including corrections and rejections.
		h := sha256.New()
		read := func(visit func(string, io.Reader) error) error {
			return localRecords(local, cache)(func(name string, r io.Reader) error {
				record := sha256.New()
				if err := visit(name, io.TeeReader(r, record)); err != nil {
					return err
				}
				h.Write(record.Sum(nil))
				return nil
			})
		}
		if e = buildIndex(ctx, tmp.Name(), read, false); e != nil {
			return cveSource{}, e
		}
		r, e := selectClaims(ctx, tmp.Name(), "", keys)
		r.Revision = fmt.Sprintf("local sha256:%x", h.Sum(nil))
		return r, e
	}
	manifestPath := filepath.Join(cache, "cve-latest-v1.json")
	var updateErr error
	if online {
		var latest cveRelease
		latest.Tag, latest.Base, latest.Delta, updateErr = getRelease(ctx)
		if updateErr == nil {
			var r cveSource
			r, updateErr = latest.selectPackages(ctx, cache, keys, true)
			if updateErr == nil {
				r.Checked = time.Now().UTC().Format(time.RFC3339Nano)
				latest.Checked = r.Checked
				b, err := json.Marshal(latest)
				if err == nil {
					err = atomicFile(manifestPath, b)
				}
				if err != nil {
					r.Issue = "CVE revision could not be cached: " + err.Error()
				}
				return r, nil
			}
		}
	}
	var saved cveRelease
	b, err := os.ReadFile(manifestPath)
	if err != nil || json.Unmarshal(b, &saved) != nil {
		if updateErr != nil {
			return cveSource{}, updateErr
		}
		return cveSource{}, errors.New("no previously synchronized CVE List")
	}
	r, err := saved.selectPackages(ctx, cache, keys, false)
	if err != nil {
		return cveSource{Checked: saved.Checked}, errors.Join(updateErr, err)
	}
	r.Checked = saved.Checked
	if updateErr != nil {
		r.Issue = "using cached CVE revision: " + updateErr.Error()
		r.CachedOnly = true
	}
	return r, nil
}
