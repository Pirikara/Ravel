package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestCompareSnapshot(t *testing.T) {
	var data bytes.Buffer
	tw := tar.NewWriter(&data)
	for _, h := range []tar.Header{
		{Name: "a/", Typeflag: tar.TypeDir},
		{Name: "a/f", Typeflag: tar.TypeReg, Size: 1},
		{Name: "h", Typeflag: tar.TypeLink, Linkname: "a/f"},
		{Name: "s", Typeflag: tar.TypeSymlink, Linkname: "/a"},
	} {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("x")))
	want := []fsEntry{
		{Path: "/a", Kind: "directory"},
		{Path: "/a/f", Kind: "file", Size: 1, SHA256: sum},
		{Path: "/h", Kind: "hardlink", Link: "a/f", Size: 1, SHA256: sum},
		{Path: "/s", Kind: "symlink", Link: "/a"},
	}
	if err := compareSnapshot(bytes.NewReader(data.Bytes()), want); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]fsEntry) []fsEntry{
		"missing":   func(s []fsEntry) []fsEntry { return s[1:] },
		"extra":     func(s []fsEntry) []fsEntry { return append(s, fsEntry{Path: "/z", Kind: "directory"}) },
		"duplicate": func(s []fsEntry) []fsEntry { s[1] = s[0]; return s },
		"kind":      func(s []fsEntry) []fsEntry { s[0].Kind = "file"; return s },
		"contents":  func(s []fsEntry) []fsEntry { s[1].SHA256 = ""; return s },
		"hard link": func(s []fsEntry) []fsEntry { s[2].SHA256 = ""; return s },
		"link text": func(s []fsEntry) []fsEntry { s[3].Link = "a"; return s },
	} {
		if err := compareSnapshot(bytes.NewReader(data.Bytes()), mutate(append([]fsEntry(nil), want...))); err == nil {
			t.Errorf("accepted %s discrepancy", name)
		}
	}
}
