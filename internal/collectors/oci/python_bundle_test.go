package oci

import (
	"archive/tar"
	"strconv"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/python"
)

func TestPythonBundleBudgets(t *testing.T) {
	// Share a backing slice so the test charges logical bytes without a
	// full image-sized allocation.
	data := make([]byte, python.MaxInstalledMetadataBytes)
	files := map[string]databaseState{}
	for i := 0; i < maxPythonBundleBytes/len(data); i++ {
		files[strconv.Itoa(i)] = databaseState{data: data}
	}
	if pythonBundleLimitExceeded(files) {
		t.Fatal("rejected exact byte limit")
	}
	files["extra"] = databaseState{data: data[:1]}
	if !pythonBundleLimitExceeded(files) {
		t.Fatal("accepted excess metadata bytes")
	}
	clear(files)
	for i := 0; i < maxPythonBundleFiles; i++ {
		files[strconv.Itoa(i)] = databaseState{}
	}
	if pythonBundleLimitExceeded(files) {
		t.Fatal("rejected exact file limit")
	}
	files["extra"] = databaseState{}
	if !pythonBundleLimitExceeded(files) {
		t.Fatal("accepted excess file count")
	}

	const name = "site-packages/host/lib/leaf-1.dist-info/METADATA"
	layer := pythonBundleLayer{}
	if err := layer.read(nil, &tar.Header{Typeflag: tar.TypeReg, Size: int64(len(data)) + 1}, name); err != nil {
		t.Fatal(err)
	}
	if v, ok := layer.files[name]; !ok || v != nil {
		t.Fatal("oversized replacement did not shadow old metadata")
	}
	layer.used = maxPythonBundleBytes
	if err := layer.read(nil, &tar.Header{Typeflag: tar.TypeReg, Size: 1}, "other"); err != nil || !layer.limited {
		t.Fatalf("layer budget not enforced: %v", err)
	}
}
