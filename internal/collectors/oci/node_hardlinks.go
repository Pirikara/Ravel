package oci

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Pirikara/Ravel/internal/collectors/npm"
)

func readNodeManifest(reader *tar.Reader, header *tar.Header) ([]byte, error) {
	if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size > npm.MaxInstalledPackageJSONBytes {
		return nil, fmt.Errorf("unsupported OCI installed Node package manifest entry: %s", header.Name)
	}
	data, err := io.ReadAll(io.LimitReader(reader, npm.MaxInstalledPackageJSONBytes+1))
	if err != nil || int64(len(data)) != header.Size {
		return nil, errors.New("invalid OCI installed Node package manifest entry")
	}
	return data, nil
}

// A hardlink can name an opaque store object that did not look like a
// manifest on the first pass. Replay only this layer, retaining only requested
// regular files. Charge each logical install against the metadata limit.
func readNodeHardlinkTargets(f *os.File, item descriptor, diffID string, pending map[string]string, manifests map[string][]byte, used int) error {
	wanted := make(map[string][]string)
	for name, target := range pending {
		wanted[target] = append(wanted[target], name)
	}
	layer, err := openLayerStream(f, item, diffID)
	if err != nil {
		return err
	}
	defer layer.close()
	for {
		header, err := layer.reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name, err := cleanLayerTarPath(header.Name)
		if err != nil {
			return err
		}
		dests, ok := wanted[name]
		if !ok {
			continue
		}
		if len(dests) == 0 {
			return fmt.Errorf("duplicate OCI Node manifest hardlink target: %s", name)
		}
		data, err := readNodeManifest(layer.reader, header)
		if err != nil {
			return fmt.Errorf("invalid OCI Node manifest hardlink target: %w", err)
		}
		for _, dest := range dests {
			used += len(data)
			if used > maxNodeMetadataTotal {
				return errors.New("OCI layer has too much installed Node package metadata")
			}
			manifests[dest] = data
		}
		wanted[name] = nil
	}
	if err := layer.verify(); err != nil {
		return err
	}
	for target, dests := range wanted {
		if len(dests) > 0 {
			return fmt.Errorf("missing OCI Node manifest hardlink target: %s", target)
		}
	}
	return nil
}
