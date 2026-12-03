package oci

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type countedArchiveFile struct {
	*os.File
	readBytes int
}

func (f *countedArchiveFile) Read(data []byte) (int, error) {
	n, err := f.File.Read(data)
	f.readBytes += n
	return n, err
}

func TestArchiveFormatProbeSkipsBlobPayload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "image.tar")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(f)
	const size = 4 << 20
	name := "blobs/sha256/" + strings.Repeat("a", 64)
	if err := w.WriteHeader(&tar.Header{Name: name, Size: size, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(w, bytes.NewReader(make([]byte, size)), size); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteHeader(&tar.Header{Name: "manifest.json", Size: 2, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("[]")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader := &countedArchiveFile{File: f}
	docker, seen, err := walkPlainArchive(reader, nil)
	if err != nil || !docker || !seen[name] {
		t.Fatalf("format probe failed: docker=%v seen=%v err=%v", docker, seen, err)
	}
	if reader.readBytes > 64<<10 {
		t.Fatalf("metadata probe read blob contents: %d bytes", reader.readBytes)
	}
}

func TestArchiveProbeRetainsHeaderValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers []tar.Header
	}{
		{"duplicate blob", []tar.Header{{Name: "blobs/sha256/" + strings.Repeat("b", 64)}, {Name: "blobs/sha256/" + strings.Repeat("b", 64)}}},
		{"unsupported entry", []tar.Header{{Name: "unused", Typeflag: tar.TypeSymlink, Linkname: "other"}}},
		{"oversized metadata", []tar.Header{{Name: "index.json", Size: maxMetadataBytes + 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			w := tar.NewWriter(&data)
			for _, header := range tc.headers {
				if err := w.WriteHeader(&header); err != nil {
					t.Fatal(err)
				}
			}
			// An oversized header is rejected before reading its missing payload.
			if _, _, err := walkPlainArchive(bytes.NewReader(data.Bytes()), nil); err == nil {
				t.Fatal("invalid archive metadata accepted")
			}
		})
	}
}
