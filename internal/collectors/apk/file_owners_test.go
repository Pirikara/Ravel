package apk

import (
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
