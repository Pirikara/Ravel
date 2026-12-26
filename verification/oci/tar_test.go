package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestCompareTar(t *testing.T) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(&tar.Header{Name: "one", Size: 1, Mode: 0644}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteHeader(&tar.Header{Name: "two", Typeflag: tar.TypeLink, Linkname: "one"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	check := func(rows []member, change func(*inventory)) error {
		want := inventory{fmt.Sprintf("sha256:%x", sha256.Sum256(buf.Bytes())), int64(buf.Len()), append([]member(nil), rows...)}
		if change != nil {
			change(&want)
		}
		return compareTar(bytes.NewReader(buf.Bytes()), want)
	}
	rows := []member{
		{0, 0, 512, 1, 1024, "one", "file", ""},
		{1024, 1024, 1536, 0, 1536, "two", "hardlink", "one"},
	}
	if err := check(rows, nil); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*inventory){
		"drop":    func(v *inventory) { v.Members = v.Members[:1] },
		"add":     func(v *inventory) { v.Members = append(v.Members, rows[1]) },
		"order":   func(v *inventory) { v.Members[0], v.Members[1] = v.Members[1], v.Members[0] },
		"link":    func(v *inventory) { v.Members[1].Link = "other" },
		"offset":  func(v *inventory) { v.Members[0].Data++ },
		"padding": func(v *inventory) { v.Members[0].Next-- },
		"length":  func(v *inventory) { v.Bytes-- },
		"digest":  func(v *inventory) { v.DiffID = "" },
	} {
		if check(rows, change) == nil {
			t.Errorf("accepted changed %s", name)
		}
	}
}
