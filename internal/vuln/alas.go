package vuln

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Only an updateinfo match supplies the package, architecture and fixed EVR.
// The release-specific ALAS RSS can add CVEs to that same advisory later.
func alasRSS(origin string) string {
	switch {
	case strings.HasPrefix(origin, "https://cdn.amazonlinux.com/al2023/"):
		return "https://alas.aws.amazon.com/AL2023/alas.rss"
	case strings.HasPrefix(origin, "https://cdn.amazonlinux.com/2/"):
		return "https://alas.aws.amazon.com/AL2/alas.rss"
	default:
		return ""
	}
}

func loadALAS(ctx context.Context, client *http.Client, dir, endpoint string, online bool) (rpmFeed, map[string][]string, error) {
	path := filepath.Join(dir, "alas-rss-"+strings.TrimPrefix(digest([]byte(endpoint)), "sha256:")+".json")
	cache := struct {
		Feed rpmFeed
		XML  []byte
	}{Feed: rpmFeed{URL: endpoint}}
	var err error
	if online {
		cache.XML, err = rpmFetch(ctx, client, endpoint, 16<<20)
		if err != nil {
			return cache.Feed, nil, err
		}
		cache.Feed.Digest = digest(cache.XML)
		cache.Feed.Checked = time.Now().UTC().Format(time.RFC3339Nano)
	} else {
		b, err := os.ReadFile(path)
		if err != nil {
			return cache.Feed, nil, errors.New("no synchronized ALAS RSS")
		}
		if json.Unmarshal(b, &cache) != nil || cache.Feed.URL != endpoint || cache.Feed.Checked == "" || cache.Feed.Digest != digest(cache.XML) {
			return rpmFeed{URL: endpoint}, nil, errors.New("invalid cached ALAS RSS")
		}
	}

	var rss struct {
		XMLName xml.Name `xml:"rss"`
		Items   []struct {
			Title       string `xml:"title"`
			Description string `xml:"description"`
		} `xml:"channel>item"`
	}
	if err := xml.Unmarshal(cache.XML, &rss); err != nil || len(rss.Items) == 0 {
		return cache.Feed, nil, errors.New("invalid ALAS RSS channel")
	}
	refs := map[string][]string{}
	for _, item := range rss.Items {
		id, _, _ := strings.Cut(strings.TrimSpace(item.Title), " ")
		for token := range strings.SplitSeq(item.Description, ",") {
			if cve := strings.TrimSpace(token); cveID.MatchString(cve) {
				refs[id] = append(refs[id], cve)
			}
		}
	}
	if online {
		b, err := json.Marshal(cache)
		if err != nil {
			return cache.Feed, nil, err
		}
		if err := atomicFile(path, b); err != nil {
			return cache.Feed, nil, err
		}
	}
	return cache.Feed, refs, nil
}

func addALASReferences(matches map[string][]Evidence, refs map[string][]string, endpoint string) {
	for _, rows := range matches {
		for i := range rows {
			ev := &rows[i]
			for _, id := range refs[ev.ID] {
				if !slices.Contains(ev.Related, id) {
					ev.RSSRelated = append(ev.RSSRelated, id)
				}
			}
			if len(ev.RSSRelated) > 0 {
				slices.Sort(ev.RSSRelated)
				ev.RSSRelated = slices.Compact(ev.RSSRelated)
				ev.SourceURLs = append(ev.SourceURLs, endpoint)
				ev.Related = append(slices.Clone(ev.Related), ev.RSSRelated...)
				slices.Sort(ev.Related)
			}
		}
	}
}
