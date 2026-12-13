package vuln

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func cranTestArchive(t *testing.T, entries ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i := 0; i < len(entries); i += 2 {
		body := []byte(entries[i+1])
		if err := tw.WriteHeader(&tar.Header{Name: entries[i], Mode: 0644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCRANArchivedReleaseUpstream(t *testing.T) {
	const old = "Package: Demo\nVersion: 1.0-1\nAuthors@R: person('A')\nConfig/test/a: ok\nURL: https://example.org,\n https://github.com/acme/previous\n"
	const current = "Package: Demo\nVersion: 2.0\nURL: https://github.com/acme/today\n"
	valid := cranTestArchive(t, "Demo/DESCRIPTION", old)
	for _, tc := range []struct {
		name          string
		currentStatus int
		archive       []byte
		want, wantErr bool
	}{
		{"older release", 200, valid, true, false},
		{"entire package archived", 404, valid, true, false},
		{"live page unavailable", 503, valid, true, false},
		{"both sources unavailable", 503, nil, false, true},
		{"missing release", 200, nil, false, false},
		{"different version", 200, cranTestArchive(t, "Demo/DESCRIPTION", current), false, true},
		{"wrong path", 200, cranTestArchive(t, "other/DESCRIPTION", old), false, true},
		{"duplicate entry", 200, cranTestArchive(t, "Demo/DESCRIPTION", old, "Demo/DESCRIPTION", old), false, true},
		{"damaged gzip trailer", 200, valid[:len(valid)-4], false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := occurrence{Component: model.Component{Version: "1.0-1"}, Key: coordinate{"cran", "Demo"}}
			endpoint, v := projectEndpoint(c)
			const archiveURL = "https://cran.r-project.org/src/contrib/Archive/Demo/Demo_1.0-1.tar.gz"
			client := &http.Client{Transport: osvTransport(func(r *http.Request) (*http.Response, error) {
				status, body := tc.currentStatus, []byte(current)
				switch r.URL.String() {
				case endpoint:
				case archiveURL:
					status, body = 200, tc.archive
					if body == nil {
						status = 404
					}
				default:
					return nil, fmt.Errorf("unexpected request %s", r.URL)
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}
			got, err := versionProjects(context.Background(), client, c, endpoint, v)
			if (err != nil) != tc.wantErr || (len(got) == 1) != tc.want {
				t.Fatalf("sources %+v, error %v", got, err)
			}
			if tc.want && (got[0].SafeURL != "https://github.com/acme/previous" || got[0].Evidence.InputDigest != digest([]byte(old)) || got[0].Evidence.InputPath != archiveURL+"!/Demo/DESCRIPTION" || got[0].Evidence.Line != 5) {
				t.Fatal(got)
			}
		})
	}
}
