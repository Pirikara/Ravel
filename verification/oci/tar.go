package main

import (
	"archive/tar"
	"crypto/sha256"
	"fmt"
	"io"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

type member struct {
	Start, Header, Data, Size, Next int64
	Name, Kind, Link                string
}

type inventory struct {
	DiffID  string
	Bytes   int64
	Members []member
}

type counter int64

func (c *counter) Write(p []byte) (int, error) {
	*c += counter(len(p))
	return len(p), nil
}

// Observe the same local bytes with Go's archive reader. Next consumes any
// extension headers, so the measured offset immediately precedes file data.
func compareTar(src io.Reader, want inventory) error {
	var n counter
	hash := sha256.New()
	stream := io.TeeReader(src, io.MultiWriter(&n, hash))
	t := tar.NewReader(stream)
	kinds := map[byte]string{tar.TypeReg: "file", tar.TypeDir: "directory", tar.TypeLink: "hardlink", tar.TypeSymlink: "symlink"}
	var start int64
	for i, row := range want.Members {
		h, err := t.Next()
		if err != nil {
			return fmt.Errorf("member %d: %w", i, err)
		}
		data := int64(n)
		next := data + ((h.Size+511)/512)*512
		got := member{start, data - 512, data, h.Size, next, h.Name, kinds[h.Typeflag], h.Linkname}
		if got != row || got.Kind == "" {
			return fmt.Errorf("member %d: archive/tar %+v, verifier %+v", i, got, row)
		}
		start = next
	}
	if _, err := t.Next(); err != io.EOF {
		return fmt.Errorf("expected end after %d members, got %v", len(want.Members), err)
	}
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return err
	}
	if int64(n) != want.Bytes || fmt.Sprintf("sha256:%x", hash.Sum(nil)) != want.DiffID {
		return fmt.Errorf("layer length or DiffID differs")
	}
	return nil
}

func compareLayers(img v1.Image, want []inventory) error {
	layers, err := img.Layers()
	if err != nil {
		return err
	}
	if len(layers) != len(want) {
		return fmt.Errorf("found %d layers, verifier reported %d", len(layers), len(want))
	}
	for i, layer := range layers {
		r, err := layer.Uncompressed()
		if err != nil {
			return err
		}
		err = compareTar(r, want[i])
		closeErr := r.Close()
		if err != nil {
			return fmt.Errorf("layer %d: %w", i, err)
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
