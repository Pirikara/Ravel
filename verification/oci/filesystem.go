package main

import (
	"archive/tar"
	"crypto/sha256"
	"fmt"
	"io"
	"path"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
)

type fsEntry struct {
	Path, Kind, Link, SHA256 string
	Size                     int64
}

// Flatten the pinned images independently of the verifier, without starting
// containers or injecting runtime files. Compare hard links by bound bytes
// as well as link names. The pinned samples all have direct regular targets.
func compareFilesystem(img v1.Image, entries []fsEntry) error {
	stream := mutate.Extract(img)
	defer stream.Close()
	return compareSnapshot(stream, entries)
}

func compareSnapshot(stream io.Reader, entries []fsEntry) error {
	t := tar.NewReader(stream)
	snapshot := make(map[string]fsEntry)
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := path.Join("/", h.Name)
		if name == "/" && h.Typeflag == tar.TypeDir {
			continue
		}
		if _, found := snapshot[name]; found {
			return fmt.Errorf("duplicate snapshot entry %s", name)
		}
		e := fsEntry{Path: name, Link: h.Linkname}
		switch h.Typeflag {
		case tar.TypeReg:
			e.Kind = "file"
			hash := sha256.New()
			if _, err := io.Copy(hash, t); err != nil {
				return err
			}
			e.SHA256 = fmt.Sprintf("%x", hash.Sum(nil))
			e.Size = h.Size
		case tar.TypeDir:
			e.Kind = "directory"
		case tar.TypeLink:
			e.Kind = "hardlink"
		case tar.TypeSymlink:
			e.Kind = "symlink"
		default:
			return fmt.Errorf("unknown snapshot entry type %d", h.Typeflag)
		}
		snapshot[name] = e
	}
	if len(snapshot) != len(entries) {
		return fmt.Errorf("snapshot has %d paths, verifier has %d", len(snapshot), len(entries))
	}
	last := ""
	for _, e := range entries {
		got, ok := snapshot[e.Path]
		if !ok || e.Path <= last {
			return fmt.Errorf("unexpected or unordered path %s", e.Path)
		}
		last = e.Path
		if got.Kind == "hardlink" {
			target := snapshot[path.Join("/", got.Link)]
			if target.Kind != "file" {
				return fmt.Errorf("missing regular hard link target %s", got.Link)
			}
			got.SHA256, got.Size = target.SHA256, target.Size
		}
		if got != e {
			return fmt.Errorf("snapshot %+v differs from verifier %+v", got, e)
		}
	}
	return nil
}
