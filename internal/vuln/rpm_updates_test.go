package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestVendorRPMFeedOnlineCacheAndBoundaries(t *testing.T) {
	const xmlData = `<updates><update type="security"><id>ALAS2023-2099-001</id><issued date="2026-12-01 10:00:00"/><severity>Important</severity><references><reference type="cve" id="CVE-2099-12345"/></references><pkglist><collection><package name="lib" arch="x86_64" epoch="1" version="1.10" release="2.amzn2023"/></collection></pkglist></update><update type="bugfix"><id>not-security</id><pkglist><collection><package name="lib" arch="x86_64" version="99" release="1"/></collection></pkglist></update></updates>`
	var data bytes.Buffer
	zw := gzip.NewWriter(&data)
	if _, err := io.WriteString(zw, xmlData); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	const root = "https://cdn.amazonlinux.com/al2023/core/guids/demo/x86_64/"
	ctx := context.Background()
	dir := t.TempDir()
	c := occurrence{Component: model.Component{ID: "affected", Version: "1:1.9-10.amzn2023", PURL: "pkg:rpm/amzn/lib?arch=x86_64&distro=amzn-2023"}, Key: coordinate{"rpm", "amzn/lib"}}
	feeds, old := rpmFeeds(c)
	if len(feeds) != 1 {
		t.Fatal(feeds)
	}
	fixed := old
	fixed.id = "fixed"
	fixed.version = "1:1.10-2.amzn2023"
	arm := old
	arm.id = "arm"
	arm.arch = "aarch64"
	targets := map[string][]rpmTarget{"lib": {old, fixed, arm}}
	network := true
	client := &http.Client{Transport: osvTransport(func(req *http.Request) (*http.Response, error) {
		if !network {
			return nil, fmt.Errorf("unexpected offline request")
		}
		var body []byte
		switch req.URL.String() {
		case feeds[0]:
			body = []byte(root)
		case root + "repodata/repomd.xml":
			body = fmt.Appendf(nil, `<repomd><data type="updateinfo"><location href="repodata/updateinfo.xml.gz"/><checksum type="sha256">%s</checksum></data></repomd>`, digest(data.Bytes())[7:])
		case root + "repodata/updateinfo.xml.gz":
			body = data.Bytes()
		default:
			return nil, fmt.Errorf("unexpected URL: %s", req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	for _, online := range []bool{true, false} {
		network = online
		feed, m, err := loadRPMFeed(ctx, client, dir, feeds[0], online, targets)
		if err != nil || feed.Checked == "" || len(m) != 1 || len(m["affected"]) != 1 {
			t.Fatalf("%t: %+v %v %v", online, feed, m, err)
		}
		ev := m["affected"][0]
		if ev.Observed != feed.Checked || ev.Published != "2026-12-01 10:00:00" || ev.Status != affected || ev.Severity != "high" || ev.Fixed != fixed.version || len(ev.Related) != 1 {
			t.Fatal(ev)
		}
	}
}

func TestALASReferencesRefreshAndOffline(t *testing.T) {
	const origin = "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/aarch64/mirror.list"
	endpoint := alasRSS(origin)
	if endpoint != "https://alas.aws.amazon.com/AL2023/alas.rss" || alasRSS("https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list") != "https://alas.aws.amazon.com/AL2/alas.rss" || alasRSS("https://yum.oracle.com/repo/") != "" {
		t.Fatal("unexpected release mapping")
	}
	const id = "ALAS2023-2099-0001"
	const one = "CVE-2099-12345"
	const two = "CVE-2099-67890"
	refs := one
	fail := false
	calls := 0
	transport := osvTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != endpoint || fail {
			return nil, fmt.Errorf("feed unavailable")
		}
		body := fmt.Sprintf(`<rss><channel><item><title>%s (important): lib</title><description>%s</description><pubDate>unchanged</pubDate></item><item><title>ALAS2023-2099-0002</title><description>CVE-2099-99999</description></item></channel></rss>`, id, refs)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	ctx := context.Background()
	dir := t.TempDir()
	client := &http.Client{Transport: transport}
	if _, _, err := loadALAS(ctx, client, dir, endpoint, false); err == nil {
		t.Fatal("unexpected cache hit")
	}
	first, _, err := loadALAS(ctx, client, dir, endpoint, true)
	if err != nil {
		t.Fatal(err)
	}
	refs = two + ", " + one + ", " + two
	fresh, additions, err := loadALAS(ctx, client, dir, endpoint, true)
	if err != nil || fresh.Digest == first.Digest {
		t.Fatalf("refresh: %+v %v", fresh, err)
	}
	matches := map[string][]Evidence{"pkg": {{ID: id, Related: []string{one}, Fixed: "1.2-1", Status: affected}}}
	addALASReferences(matches, additions, endpoint)
	ev := matches["pkg"][0]
	if len(matches) != 1 || len(matches["pkg"]) != 1 || !slices.Equal(ev.Related, []string{one, two}) || !slices.Equal(ev.RSSRelated, []string{two}) || !slices.Equal(ev.SourceURLs, []string{endpoint}) || ev.Fixed != "1.2-1" || ev.Status != affected {
		t.Fatalf("%+v", ev)
	}
	fail = true
	if _, _, err := loadALAS(ctx, client, dir, endpoint, true); err == nil {
		t.Fatal("failed refresh marked successful")
	}
	cached, replayed, err := loadALAS(ctx, client, dir, endpoint, false)
	if err != nil || cached != fresh || !slices.Equal(replayed[id], additions[id]) || calls != 3 {
		t.Fatalf("offline: %+v %v", cached, err)
	}
}

func TestAmazonRSSFailureRetainsRPMMatch(t *testing.T) {
	const base = "https://cdn.amazonlinux.com/al2023/core/guids/demo/aarch64/"
	const id = "ALAS2023-2099-4321"
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	_, err := io.WriteString(zw, `<updates><update type="security"><id>`+id+`</id><pkglist><collection><package name="lib" arch="aarch64" version="2" release="1"/></collection></pkglist></update></updates>`)
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	c := occurrence{Component: model.Component{ID: "lib", Kind: "package", Name: "lib", Version: "1-1", PURL: "pkg:rpm/amzn/lib?arch=aarch64&distro=amzn-2023"}, Key: coordinate{"rpm", "amzn/lib"}}
	feeds, _ := rpmFeeds(c)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	rpmUnavailable, rssUnavailable := false, true
	http.DefaultTransport = osvTransport(func(req *http.Request) (*http.Response, error) {
		var body []byte
		switch req.URL.String() {
		case feeds[0]:
			if rpmUnavailable {
				return nil, fmt.Errorf("vendor repository unavailable")
			}
			body = []byte(base)
		case base + "repodata/repomd.xml":
			body = fmt.Appendf(nil, `<repomd><data type="updateinfo"><location href="repodata/u.xml.gz"/><checksum type="sha256">%s</checksum></data></repomd>`, digest(z.Bytes())[7:])
		case base + "repodata/u.xml.gz":
			body = z.Bytes()
		case alasRSS(feeds[0]):
			if rssUnavailable {
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			body = []byte("<rss><channel><item><title>" + id + "</title><description>CVE-2099-12345</description></item></channel></rss>")
		default:
			t.Fatalf("unexpected URL %s", req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	dir := t.TempDir()
	collect := func(online bool) *rpmUpdates {
		return collectRPMUpdates(context.Background(), dir, []occurrence{c}, online)
	}
	data := collect(true)
	rss := data.Feeds[alasRSS(feeds[0])]
	if rss.Issue == "" || rss.Checked != "" || data.Feeds[feeds[0]].Checked == "" || len(data.Matches["lib"]) != 1 || data.Matches["lib"][0].Status != affected || data.Matches["lib"][0].Fixed != "2-1" {
		t.Fatalf("unexpected partial result %+v", data)
	}
	rssUnavailable = false
	fresh := collect(true)
	rpmUnavailable, rssUnavailable = true, true
	for _, online := range []bool{true, false} {
		got := collect(online)
		for _, url := range []string{feeds[0], alasRSS(feeds[0])} {
			feed := got.Feeds[url]
			if feed.Checked == "" || feed.Checked != fresh.Feeds[url].Checked || (feed.Issue != "") != online {
				t.Fatalf("online=%t, feed=%+v", online, feed)
			}
		}
		rows := got.Matches["lib"]
		if len(rows) != 1 || rows[0].Fixed != "2-1" || !slices.Equal(rows[0].RSSRelated, []string{"CVE-2099-12345"}) || (rows[0].Status == unknown) != online {
			t.Fatalf("online=%t, matches=%+v", online, rows)
		}
	}
	origin := feeds[0]
	if err := os.Remove(filepath.Join(dir, "rpm-updateinfo-"+strings.TrimPrefix(fresh.Feeds[origin].Digest, "sha256:"))); err != nil {
		t.Fatal(err)
	}
	doc := model.Document{Components: []model.Component{c.Component}}
	s, err := Collect(context.Background(), doc, Options{CacheDir: dir, RPM: true, Network: true})
	if err != nil {
		t.Fatal(err)
	}
	report, err := Evaluate(doc, s)
	if err == nil || !report.Partial || report.RefreshFailures[origin] != fresh.Feeds[origin].Checked || !report.VendorFeeds[origin].Unavailable || len(report.Findings) != 0 {
		t.Fatalf("missing cached asset: %+v %v", report, err)
	}
}
