package apk

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
)

func TestAPKFileOwnersConvertedDatabase(t *testing.T) {
	const base = "../../../testdata/fixtures/apk-v3-converted/"
	for _, name := range []string{"reference/installed-v2", "lib/apk/db/installed.adb", "reference/installed-zstd.adb", "reference/installed-none.adb"} {
		data, err := os.ReadFile(base + name)
		if err != nil {
			t.Fatal(err)
		}
		owners := common.FileOwners{"/bin/busybox": {}, "/usr/lib/libcrypto.so.3": {}, "/bin/absent": {}}
		doc, err := CollectBytesWithOwners(data, name, ".", owners)
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]string{}
		for _, c := range doc.Components {
			ids[c.Name] = c.ID
		}
		for path, want := range map[string]struct{ pkg, digest string }{
			"/bin/busybox":            {"busybox", "sha1:2c177657ac05f03f52157e53062596d43054ccef"},
			"/usr/lib/libcrypto.so.3": {"libcrypto3", "sha1:06ee86701c042438f1273d5b2ece28dc0e1d475b"},
		} {
			got := owners[path]
			if got.Ambiguous || got.ID == "" || got.ID != ids[want.pkg] || got.Digest != want.digest || got.Evidence.Pointer != path {
				t.Errorf("%s: %s got %+v", name, path, got)
			}
		}
		if owners["/bin/absent"].ID != "" || len(owners) != 3 {
			t.Fatal("unexpected APK file record")
		}
	}
}

func TestAPKFileBudget(t *testing.T) {
	r := adbReader{data: make([]byte, 12)}
	binary.LittleEndian.PutUint32(r.data, 3)
	const tag = adbTypeObject << 28
	b := fileBudget{entries: 2, words: 6}
	if values, err := r.fileArray(tag, &b); err != nil || len(values) != 2 || b.entries != 0 || b.words != 3 {
		t.Fatalf("array failed: %+v %v", b, err)
	}
	if values, err := r.fileArray(tag, &b); err == nil || values != nil || b.words != 3 {
		t.Fatal("array exceeded entry budget")
	}
	if _, err := r.readObject(tag, adbTypeObject, &b); err != nil || b.words != 0 {
		t.Fatalf("exact budget: %+v %v", b, err)
	}
	if values, err := r.readObject(tag, adbTypeObject, &b); err == nil || values != nil {
		t.Fatal("repeat read exceeded word budget")
	}
	b = fileBudget{entries: 2, words: 2}
	if values, err := r.fileArray(tag, &b); err == nil || values != nil || b.entries != 2 {
		t.Fatal("array exceeded word budget")
	}
}
