package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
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
