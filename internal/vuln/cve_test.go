package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCVEIndexOverlay(t *testing.T) {
	base := filepath.Join(t.TempDir(), "base.sqlite")
	delta := filepath.Join(t.TempDir(), "delta.sqlite")
	const prefix = "CVE-2099-"
	rec := func(suffix, state, name string) string {
		return fmt.Sprintf(`{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"%s%s","state":"%s","datePublished":"2025-10-01T00:00:00Z"},"containers":{"cna":{"affected":[{"packageURL":"pkg:npm/%s","versions":[{"version":"1.0.0","status":"affected"}]}]}}}`, prefix, suffix, state, name)
	}
	read := func(records map[string]string) recordReader {
		return func(visit func(string, io.Reader) error) error {
			for suffix, raw := range records {
				if e := visit(prefix+suffix+".json", strings.NewReader(raw)); e != nil {
					return e
				}
			}
			return nil
		}
	}
	ctx := context.Background()
	if e := buildIndex(ctx, base, read(map[string]string{"0001": rec("0001", "PUBLISHED", "demo"), "0002": rec("0002", "PUBLISHED", "demo"), "0003": rec("0003", "PUBLISHED", "demo")}), false); e != nil {
		t.Fatal(e)
	}
	if e := buildIndex(ctx, delta, read(map[string]string{"0001": rec("0001", "REJECTED", "demo"), "0002": rec("0002", "PUBLISHED", "new-name")}), true); e != nil {
		t.Fatal(e)
	}
	result, e := selectClaims(ctx, base, delta, []coordinate{{"npm", "demo"}})
	if e != nil || result.Records != 3 || result.Indexed != 2 || len(result.Claims) != 1 || result.Claims[0].ID != prefix+"0003" || result.Claims[0].Published != "2025-10-01T00:00:00Z" {
		t.Fatalf("%+v %v", result, e)
	}
}

func TestCVESyncKeepsPreviousReleaseIfNewAssetFails(t *testing.T) {
	ctx := context.Background()
	cache := t.TempDir()
	keys := []coordinate{{"npm", "demo"}}
	const id = "CVE-2099-12345"
	const record = `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-12345","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"packageURL":"pkg:npm/demo","versions":[{"version":"1.0.0","status":"affected"}]}]}}}`
	const previousTag = "cve_2099-01-01_0000Z"
	const previousName = "2099-01-01_all_CVEs_at_midnight.zip"
	previous := cveRelease{Tag: previousTag, Base: releaseAsset{Name: previousName, Digest: digest([]byte("previous zip")), Size: 12, URL: "https://github.com/CVEProject/cvelistV5/releases/download/" + previousTag + "/" + previousName}}
	index := indexFilename(cache, previous.Base.Digest)
	if err := buildIndex(ctx, index, func(visit func(string, io.Reader) error) error { return visit(id+".json", strings.NewReader(record)) }, false); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(cache, "cve-latest-v1.json")
	const tag = "cve_2099-01-02_0000Z"
	const file = "2099-01-02_all_CVEs_at_midnight.zip"
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	offerPrevious := true
	http.DefaultTransport = cveTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.github.com" {
			if offerPrevious {
				body, err := json.Marshal(map[string]any{"tag_name": previous.Tag, "assets": []releaseAsset{previous.Base}})
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, err
			}
			body := fmt.Sprintf(`{"tag_name":%q,"assets":[{"name":%q,"size":1,"digest":%q,"browser_download_url":%q}]}`, tag, file, digest([]byte("b")), "https://github.com/CVEProject/cvelistV5/releases/download/"+tag+"/"+file)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	s, err := loadCVEs(ctx, cache, "", keys, true)
	if err != nil || s.Checked == "" || s.CachedOnly || s.Issue != "" {
		t.Fatalf("initial sync: %+v %v", s, err)
	}
	last := s.Checked
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	offerPrevious = false
	s, err = loadCVEs(ctx, cache, "", keys, true)
	if err != nil || !s.CachedOnly || s.Checked != last || s.Issue == "" || !strings.HasPrefix(s.Revision, previous.Tag) || len(s.Claims) != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil || string(data) != string(manifest) {
		t.Fatal("failed sync replaced cached manifest", err)
	}
	// The old index layout has the same coordinate rows but no advisory links.
	old := filepath.Join(cache, "cve-index-v1-"+strings.TrimPrefix(previous.Base.Digest, "sha256:")+".sqlite")
	if err := os.Rename(index, old); err != nil {
		t.Fatal(err)
	}
	s, err = loadCVEs(ctx, cache, "", keys, false)
	if err != nil || s.Checked != last || s.RepositoryLinks || len(s.Claims) != 1 {
		t.Fatalf("offline legacy index: %+v, %v", s, err)
	}
	// v0.2.0 manifests have no observation time; a failed refresh must not invent one.
	legacy, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = loadCVEs(ctx, cache, "", keys, true)
	if err != nil || s.Checked != "" || !s.CachedOnly || len(s.Claims) != 1 {
		t.Fatalf("legacy manifest: %+v %v", s, err)
	}
}

type cveTestTransport func(*http.Request) (*http.Response, error)

func (f cveTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
