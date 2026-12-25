package oci

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
)

// Each pass reads from the same open blob and checks both its descriptor
// and its uncompressed diff ID, including data past the tar end markers.
type layerStream struct {
	reader *tar.Reader
	verify func() error
	close  func()
}

func openLayerStream(f *os.File, item descriptor, diffID string) (*layerStream, error) {
	closeDecoder := func() {}
	compressedHash := sha256.New()
	compressed := io.TeeReader(io.NewSectionReader(f, 0, item.Size), compressedHash)
	var uncompressed io.Reader = compressed
	switch item.MediaType {
	case plainLayerType, plainNonDistType, dockerPlainLayerType:
		// Already a tar stream.
	case gzipLayerType, gzipNonDistType, dockerGzipLayerType, dockerForeignLayerType:
		gz, err := gzip.NewReader(compressed)
		if err != nil {
			return nil, err
		}
		closeDecoder = func() { _ = gz.Close() }
		uncompressed = gz
	case zstdLayerType, zstdNonDistType:
		// Bound the decoder window separately from the expanded layer size.
		zr, err := zstd.NewReader(compressed, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
		if err != nil {
			return nil, err
		}
		closeDecoder = zr.Close
		uncompressed = zr
	default:
		return nil, fmt.Errorf("unsupported OCI layer media type %s", item.MediaType)
	}
	diffHash := sha256.New()
	limited := &io.LimitedReader{R: uncompressed, N: maxExpandedLayer + 1}
	stream := io.TeeReader(limited, diffHash)

	verify := func() error {
		if _, err := io.Copy(io.Discard, stream); err != nil {
			return err
		}
		if maxExpandedLayer+1-limited.N > maxExpandedLayer {
			return errors.New("OCI layer decompressed size exceeded limit")
		}
		if _, err := io.Copy(io.Discard, compressed); err != nil {
			return err
		}
		if "sha256:"+hex.EncodeToString(compressedHash.Sum(nil)) != item.Digest {
			return errors.New("OCI layer blob digest mismatch")
		}
		if "sha256:"+hex.EncodeToString(diffHash.Sum(nil)) != diffID {
			return errors.New("OCI layer diff ID mismatch")
		}

		return nil
	}
	return &layerStream{reader: tar.NewReader(stream), verify: verify, close: closeDecoder}, nil
}
