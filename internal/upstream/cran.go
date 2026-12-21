package upstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/rdescription"
)

var cranVersion = regexp.MustCompile(`^[0-9]+([.-][0-9]+)*$`)

func cranArchiveURL(name, version string) string {
	return "https://cran.r-project.org/src/contrib/Archive/" + url.PathEscape(name) + "/" + url.PathEscape(name+"_"+version+".tar.gz")
}

// The live DESCRIPTION belongs to the current release. Archived packages can
// also lose their live page entirely while historical tarballs remain available.
func cranReleaseDescription(ctx context.Context, client *http.Client, current, name, version string) ([]byte, map[string]rdescription.Field, string, error) {
	data, liveErr := getProjectMetadata(ctx, client, current, rdescription.MaxBytes)
	var fields map[string]rdescription.Field
	if liveErr == nil && data != nil {
		fields, liveErr = rdescription.Parse(data)
		if liveErr == nil && fields["Package"].Value == name && fields["Version"].Value == version {
			return data, fields, current, nil
		}
	}
	archive := cranArchiveURL(name, version)
	data, err := archivedCRANDescription(ctx, client, archive, name)
	if err != nil || data == nil {
		return nil, nil, "", errors.Join(liveErr, err)
	}
	fields, err = rdescription.Parse(data)
	if err != nil {
		return nil, nil, "", err
	}
	if fields["Package"].Value != name || fields["Version"].Value != version {
		return nil, nil, "", errors.New("archived R DESCRIPTION does not identify the requested release")
	}
	return data, fields, archive + "!/" + name + "/DESCRIPTION", nil
}

func archivedCRANDescription(ctx context.Context, client *http.Client, endpoint, name string) ([]byte, error) {
	archive, err := getProjectMetadata(ctx, client, endpoint, 16<<20)
	if err != nil || archive == nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	stream := &io.LimitedReader{R: gz, N: 64 << 20}
	tr := tar.NewReader(stream)
	var description []byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if strings.TrimPrefix(h.Name, "./") != name+"/DESCRIPTION" {
			continue
		}
		if description != nil || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > rdescription.MaxBytes {
			return nil, errors.New("invalid DESCRIPTION entry in CRAN archive")
		}
		description, err = readBounded(tr, rdescription.MaxBytes)
		if err != nil {
			return nil, err
		}
	}
	// Validate the gzip trailer even when tar has already reached its end marker.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return nil, err
	}
	if stream.N == 0 || description == nil {
		return nil, errors.New("missing DESCRIPTION or oversized CRAN archive")
	}
	return description, nil
}
