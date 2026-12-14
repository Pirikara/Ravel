package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/collectors/rpm"
	"github.com/klauspost/compress/zstd"
	packageurl "github.com/package-url/packageurl-go"
)

type rpmFeed struct {
	URL         string `json:"url"`
	Digest      string `json:"digest,omitempty"`
	Checked     string `json:"checkedAt,omitempty"`
	Issue       string `json:"issue,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`
}
type rpmUpdates struct {
	Feeds   map[string]rpmFeed    `json:"feeds"`
	Matches map[string][]Evidence `json:"matches"`
}
type rpmTarget struct{ name, version, arch, id string }

var distroMajor = regexp.MustCompile(`^[0-9]{1,4}$`)

func rpmFeeds(c occurrence) ([]string, rpmTarget) {
	if c.Key.Ecosystem != "rpm" || c.IdentityIssue != "" {
		return nil, rpmTarget{}
	}
	p, err := packageurl.FromString(c.PURL)
	if err != nil {
		return nil, rpmTarget{}
	}
	q := p.Qualifiers.Map()
	d, ok := strings.CutPrefix(q["distro"], p.Namespace+"-")
	major, _, _ := strings.Cut(d, ".")
	if !ok || !distroMajor.MatchString(major) {
		return nil, rpmTarget{}
	}
	// noarch packages occur on multiple architectures. Read the x86_64
	// repository and require a noarch update entry before matching.
	arch := q["arch"]
	repoArch := arch
	if repoArch == "noarch" {
		repoArch = "x86_64"
	}
	if !slices.Contains([]string{"x86_64", "aarch64"}, repoArch) {
		return nil, rpmTarget{}
	}
	target := rpmTarget{p.Name, c.Version, arch, c.ID}
	switch p.Namespace {
	case "amzn":
		switch major {
		case "2":
			return []string{"https://cdn.amazonlinux.com/2/core/latest/" + repoArch + "/mirror.list"}, target
		case "2023":
			return []string{"https://cdn.amazonlinux.com/al2023/core/mirrors/latest/" + repoArch + "/mirror.list"}, target
		}
	case "fedora":
		return []string{"https://dl.fedoraproject.org/pub/fedora/linux/updates/" + major + "/Everything/" + repoArch + "/"}, target
	case "ol":
		switch major {
		case "8", "9", "10":
			prefix := "https://yum.oracle.com/repo/OracleLinux/OL" + major + "/"
			return []string{prefix + "baseos/latest/" + repoArch + "/", prefix + "appstream/" + repoArch + "/"}, target
		}
	}
	return nil, rpmTarget{}
}

type rpmRepoIndex struct {
	Items []struct {
		Type     string `xml:"type,attr"`
		Location struct {
			Href string `xml:"href,attr"`
		} `xml:"location"`
		Checksum struct {
			Type  string `xml:"type,attr"`
			Value string `xml:",chardata"`
		} `xml:"checksum"`
	} `xml:"data"`
}
type rpmUpdate struct {
	Status   string `xml:"status,attr"`
	Type     string `xml:"type,attr"`
	ID       string `xml:"id"`
	Severity string `xml:"severity"`
	Issued   struct {
		Date string `xml:"date,attr"`
	} `xml:"issued"`
	Updated struct {
		Date string `xml:"date,attr"`
	} `xml:"updated"`
	References []struct {
		Type string `xml:"type,attr"`
		ID   string `xml:"id,attr"`
	} `xml:"references>reference"`
	Collections []struct {
		Module   *struct{} `xml:"module"`
		Packages []struct {
			Name    string `xml:"name,attr"`
			Arch    string `xml:"arch,attr"`
			Epoch   string `xml:"epoch,attr"`
			Version string `xml:"version,attr"`
			Release string `xml:"release,attr"`
		} `xml:"package"`
	} `xml:"pkglist>collection"`
}

func rpmFetch(ctx context.Context, client *http.Client, endpoint string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vendor repository HTTP %d", res.StatusCode)
	}
	return readBounded(res.Body, limit)
}

func rpmMetadata(ctx context.Context, client *http.Client, origin string) (string, string, error) {
	base := origin
	if strings.HasSuffix(origin, "/mirror.list") {
		b, err := rpmFetch(ctx, client, origin, 16<<10)
		if err != nil {
			return "", "", err
		}
		options := strings.Fields(string(b))
		if len(options) == 0 {
			return "", "", errors.New("empty Amazon Linux mirror list")
		}
		mirror, err := url.Parse(options[0])
		if err != nil || mirror.Scheme != "https" || mirror.Host != "cdn.amazonlinux.com" || mirror.User != nil || mirror.RawQuery != "" || mirror.Fragment != "" {
			return "", "", errors.New("unexpected Amazon Linux mirror")
		}
		base = strings.TrimSuffix(mirror.String(), "/") + "/"
	}
	b, err := rpmFetch(ctx, client, base+"repodata/repomd.xml", 4<<20)
	if err != nil {
		return "", "", err
	}
	var index rpmRepoIndex
	if err = xml.Unmarshal(b, &index); err != nil {
		return "", "", err
	}
	for _, item := range index.Items {
		if item.Type != "updateinfo" {
			continue
		}
		href := item.Location.Href
		if !strings.HasPrefix(href, "repodata/") || strings.ContainsAny(strings.TrimPrefix(href, "repodata/"), "/?#%") || !(strings.HasSuffix(href, ".xml.gz") || strings.HasSuffix(href, ".xml.zst")) {
			return "", "", errors.New("unsupported vendor updateinfo location")
		}
		sum, err := hex.DecodeString(item.Checksum.Value)
		if item.Checksum.Type != "sha256" || err != nil || len(sum) != sha256.Size {
			return "", "", errors.New("unsupported vendor updateinfo checksum")
		}
		return base + href, item.Checksum.Value, nil
	}
	return "", "", errors.New("repository has no updateinfo metadata")
}

func rpmUpdateMatches(reader io.Reader, targets map[string][]rpmTarget, feed rpmFeed) (map[string][]Evidence, error) {
	matches := map[string][]Evidence{}
	limiter := &io.LimitedReader{R: reader, N: 384 << 20}
	dec := xml.NewDecoder(limiter)
	root := false
	for {
		token, err := dec.Token()
		if err == io.EOF && root && limiter.N > 0 {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading vendor updateinfo: %w", err)
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if !root {
			if start.Name.Local != "updates" {
				return nil, errors.New("invalid vendor updateinfo root")
			}
			root = true
			continue
		}
		if start.Name.Local != "update" {
			continue
		}
		var u rpmUpdate
		if err = dec.DecodeElement(&u, &start); err != nil {
			return nil, err
		}
		if u.Type != "security" || u.ID == "" || slices.Contains([]string{"withdrawn", "retracted", "testing", "pending"}, strings.ToLower(u.Status)) {
			continue
		}
		var related []string
		for _, r := range u.References {
			if strings.EqualFold(r.Type, "cve") && cveID.MatchString(r.ID) {
				related = append(related, r.ID)
			}
		}
		slices.Sort(related)
		related = slices.Compact(related)
		sev := strings.ToLower(u.Severity)
		switch sev {
		case "important":
			sev = "high"
		case "moderate":
			sev = "medium"
		}
		for _, col := range u.Collections {
			for _, pkg := range col.Packages {
				for _, t := range targets[pkg.Name] {
					if pkg.Arch != t.arch || pkg.Version == "" || pkg.Release == "" {
						continue
					}
					fixed := pkg.Version + "-" + pkg.Release
					if pkg.Epoch != "" && pkg.Epoch != "0" {
						fixed = pkg.Epoch + ":" + fixed
					}
					cmp, valid := rpm.CompareVersions(t.version, fixed)
					if valid && cmp >= 0 {
						continue
					}
					st := affected
					if !valid || col.Module != nil {
						st = unknown
					}
					matches[t.id] = append(matches[t.id], Evidence{Source: "rpm-updateinfo", ID: u.ID, URL: feed.URL, Digest: feed.Digest, Published: u.Issued.Date, Updated: u.Updated.Date, Status: st, Severity: sev, Fixed: fixed, Related: related})
				}
			}
		}
	}
	return matches, nil
}

func loadRPMFeed(ctx context.Context, client *http.Client, dir, origin string, online bool, targets map[string][]rpmTarget) (rpmFeed, map[string][]Evidence, error) {
	// Pin a compressed file by its publisher's digest. Publish the cache pointer
	// only after checksum validation and successful XML parsing.
	prefix := filepath.Join(dir, "rpm-updates-"+strings.TrimPrefix(digest([]byte(origin)), "sha256:"))
	feed := rpmFeed{URL: origin}
	var checksum string
	if online {
		var err error
		feed.URL, checksum, err = rpmMetadata(ctx, client, origin)
		if err != nil {
			return feed, nil, err
		}
		feed.Digest = "sha256:" + checksum
	} else {
		raw, err := os.ReadFile(prefix + ".json")
		if err != nil {
			return feed, nil, errors.New("no synchronized vendor repository metadata")
		}
		if err = json.Unmarshal(raw, &feed); err != nil || !sha256Digest.MatchString(feed.Digest) || feed.Checked == "" {
			return rpmFeed{URL: origin}, nil, errors.New("invalid cached vendor metadata")
		}
		checksum = strings.TrimPrefix(feed.Digest, "sha256:")
	}
	filename := filepath.Join(dir, "rpm-updateinfo-"+checksum)
	b, err := os.ReadFile(filename)
	downloaded := false
	if err != nil && online {
		b, err = rpmFetch(ctx, client, feed.URL, 64<<20)
		downloaded = true
	}
	if err != nil {
		return feed, nil, err
	}
	if digest(b) != feed.Digest {
		return feed, nil, errors.New("vendor updateinfo checksum mismatch")
	}
	var reader io.ReadCloser
	if strings.HasSuffix(feed.URL, ".zst") {
		d, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
		if err != nil {
			return feed, nil, err
		}
		reader = d.IOReadCloser()
	} else {
		reader, err = gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return feed, nil, err
		}
	}
	defer reader.Close()
	matches, err := rpmUpdateMatches(reader, targets, feed)
	if err != nil {
		return feed, nil, err
	}
	if online {
		feed.Checked = time.Now().UTC().Format(time.RFC3339Nano)
	}
	for _, records := range matches {
		for i := range records {
			records[i].Observed = feed.Checked
			records[i].Publisher = origin
		}
	}
	if downloaded {
		if err = atomicFile(filename, b); err != nil {
			return feed, nil, err
		}
	}
	if online {
		b, err = json.Marshal(feed)
		if err == nil {
			err = atomicFile(prefix+".json", b)
		}
		if err != nil {
			return feed, nil, err
		}
	}
	return feed, matches, nil
}

// Only a previously verified feed can supply results after a failed refresh.
func readVendorMetadata[T any](origin string, online bool, read func(bool) (rpmFeed, T, error)) (rpmFeed, T) {
	feed, data, err := read(online)
	if err == nil {
		return feed, data
	}
	failure := rpmFeed{URL: origin, Issue: err.Error()}
	if online {
		cached, previous, cacheErr := read(false)
		if cacheErr == nil {
			cached.Issue = "using cached vendor metadata after refresh failed: " + err.Error()
			return cached, previous
		}
		failure.Checked = cached.Checked
	} else {
		failure.Checked = feed.Checked
	}
	failure.Unavailable = true
	var empty T
	return failure, empty
}

func collectRPMUpdates(ctx context.Context, dir string, occs []occurrence, online bool) *rpmUpdates {
	targets := map[string]map[string][]rpmTarget{}
	for _, c := range occs {
		feeds, t := rpmFeeds(c)
		for _, feed := range feeds {
			if targets[feed] == nil {
				targets[feed] = map[string][]rpmTarget{}
			}
			targets[feed][t.name] = append(targets[feed][t.name], t)
		}
	}
	source := &rpmUpdates{Feeds: map[string]rpmFeed{}, Matches: map[string][]Evidence{}}
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rssRefs := map[string]map[string][]string{}
	for _, origin := range slices.Sorted(maps.Keys(targets)) {
		feed, matches := readVendorMetadata(origin, online, func(refresh bool) (rpmFeed, map[string][]Evidence, error) {
			return loadRPMFeed(ctx, client, dir, origin, refresh, targets[origin])
		})
		source.Feeds[origin] = feed
		if endpoint := alasRSS(origin); endpoint != "" && len(matches) > 0 {
			if _, loaded := source.Feeds[endpoint]; !loaded {
				rss, refs := readVendorMetadata(endpoint, online, func(refresh bool) (rpmFeed, map[string][]string, error) {
					return loadALAS(ctx, client, dir, endpoint, refresh)
				})
				source.Feeds[endpoint] = rss
				rssRefs[endpoint] = refs
			}
			addALASReferences(matches, rssRefs[endpoint], endpoint)
		}
		for id, rows := range matches {
			if feed.Issue != "" {
				for i := range rows {
					rows[i].Status = unknown
				}
			}
			source.Matches[id] = append(source.Matches[id], rows...)
		}
	}
	return source
}
