package python

import (
	"archive/zip"
	"bytes"
	"os"
	"testing"
)

func TestVendoredLinkAndRegularFileWithSamePath(t *testing.T) {
	const meta = "lib/_vendor/leaf-1.dist-info/METADATA"
	const code = "lib/_vendor/leaf.py"
	for _, dup := range []string{meta, code} {
		for _, first := range []bool{false, true} {
			var b bytes.Buffer
			w := zip.NewWriter(&b)
			add := func(name string, link bool) {
				h := zip.FileHeader{Name: name}
				if link {
					h.SetMode(os.ModeSymlink | 0777)
				}
				f, err := w.CreateHeader(&h)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write([]byte("data")); err != nil {
					t.Fatal(err)
				}
			}
			if first {
				add(dup, true)
			}
			add(meta, false)
			add(code, false)
			if !first {
				add(dup, true)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			r, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
			if err != nil {
				t.Fatal(err)
			}
			var a archiveInventory
			a.zip(r)
			if !a.Partial || dup == meta && a.Data[meta] != nil || dup == code && a.code[code] == 1 {
				t.Errorf("duplicate %q link first %t retained", dup, first)
			}
		}
	}
}
