package oci

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

func TestImageCacheRoundTripAndIsolation(t *testing.T) {
	cache := &AnalysisCache{directory: t.TempDir(), buildID: "build-one"}
	doc := common.NewDocument("source", "sample", "oci", nil)
	doc.Components = append(doc.Components, model.Component{ID: "example", Name: "example", Version: "1.0.0", Evidence: []model.Evidence{{InputPath: "oci:layer!/metadata", InputDigest: "sha256:metadata"}}})
	entry := cache.entry("archive", "digest", "sample", "linux/arm64", "source")
	entry.store(doc)
	got, ok := entry.load()
	if !ok || !equalNativeJSON(got, doc) {
		t.Fatalf("cache changed native document: ok=%v got=%#v", ok, got)
	}
	got.Components[0].Name = "changed"
	if again, ok := entry.load(); !ok || again.Components[0].Name != "example" {
		t.Fatal("load shared mutable document state")
	}
	for _, key := range [][]string{
		{"layout", "digest", "sample", "linux/arm64", "source"},
		{"archive", "other", "sample", "linux/arm64", "source"},
		{"archive", "digest", "other", "linux/arm64", "source"},
		{"archive", "digest", "sample", "linux/amd64", "source"},
		{"archive", "digest", "sample", "linux/arm64", "other"},
	} {
		if _, ok := cache.entry(key[0], key[1], key[2], key[3], key[4]).load(); ok {
			t.Fatalf("different input reused result: %v", key)
		}
	}
	cache.buildID = "build-two"
	if _, ok := cache.entry("archive", "digest", "sample", "linux/arm64", "source").load(); ok {
		t.Fatal("different binary reused old analysis")
	}
	info, err := os.Stat(filepath.Join(cache.directory, entry.key+".json.gz"))
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("cache file permissions: %v %v", info, err)
	}
}

func TestImageCacheIncompleteAndCorruptEntries(t *testing.T) {
	cache := &AnalysisCache{directory: t.TempDir(), buildID: "build"}
	entry := cache.entry("archive", "digest", "sample", "", "source")
	doc := common.NewDocument("source", "sample", "oci", nil)
	entry.store(doc)
	file := filepath.Join(cache.directory, entry.key+".json.gz")
	valid, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	badChecksum := bytes.Clone(valid)
	badChecksum[len(badChecksum)-8] ^= 1
	for _, data := range [][]byte{[]byte("invalid"), valid[:len(valid)-1], badChecksum} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := entry.load(); ok {
			t.Fatal("corrupt or incomplete entry accepted")
		}
	}
	for _, change := range []func(*imageCacheRecord){
		func(r *imageCacheRecord) { r.Key = "other-key" },
		func(r *imageCacheRecord) { r.Version++ },
		func(r *imageCacheRecord) { r.Document.SchemaVersion = "future" },
		func(r *imageCacheRecord) { r.Document.Coverage.Manager = "other" },
	} {
		r := imageCacheRecord{imageCacheVersion, entry.key, doc}
		change(&r)
		var buffer bytes.Buffer
		w := gzip.NewWriter(&buffer)
		if err := json.NewEncoder(w).Encode(r); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, buffer.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := entry.load(); ok {
			t.Fatal("incompatible cache record accepted")
		}
	}
	entry.store(doc)
	if _, ok := entry.load(); !ok {
		t.Fatal("cache could not recover")
	}
}

func TestImageCacheConcurrentWritersAndBudget(t *testing.T) {
	cache := &AnalysisCache{directory: t.TempDir(), buildID: "build"}
	doc := common.NewDocument("source", "sample", "oci", nil)
	entry := cache.entry("archive", "digest", "sample", "", "source")
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 4 {
				entry.store(doc)
				if got, ok := entry.load(); ok && !equalNativeJSON(got, doc) {
					t.Error("partial document observed")
				}
			}
		})
	}
	wg.Wait()
	if _, ok := entry.load(); !ok {
		t.Fatal("concurrent cache publication failed")
	}
	old := filepath.Join(cache.directory, strings.Repeat("a", 64)+".json.gz")
	if err := os.WriteFile(old, bytes.Repeat([]byte("a"), 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	then := time.Unix(1, 0)
	if err := os.Chtimes(old, then, then); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(cache.directory, "notes.txt")
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	pruneImageCache(cache.directory, 1024)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old cache entry was not evicted")
	}
	if b, err := os.ReadFile(unrelated); err != nil || string(b) != "keep" {
		t.Fatal("unrelated file changed")
	}
}

func TestImageCacheUnavailableAndDefaultDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cache := &AnalysisCache{directory: filepath.Join(file, "cache"), buildID: "build"}
	entry := cache.entry("archive", "digest", "sample", "", "source")
	entry.store(common.NewDocument("source", "sample", "oci", nil))
	if _, ok := entry.load(); ok {
		t.Fatal("invalid cache directory accepted")
	}
	t.Setenv("RAVEL_CACHE_DIR", t.TempDir())
	if c := NewAnalysisCache(""); c == nil || c.directory != filepath.Join(os.Getenv("RAVEL_CACHE_DIR"), "images-v1") {
		t.Fatal("cache directory environment not respected")
	}
	explicit := t.TempDir()
	if c := NewAnalysisCache(explicit); c == nil || c.directory != filepath.Join(explicit, "images-v1") {
		t.Fatal("explicit directory did not override environment")
	}
}

func TestImageCacheSerializationBound(t *testing.T) {
	doc := common.NewDocument("source", "sample", "oci", nil)
	doc.Components = []model.Component{{Name: strings.Repeat("\x00", 4096)}}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	budget := int64(len(encoded) - 1)
	if cacheValueFits(reflect.ValueOf(doc), &budget) {
		t.Fatal("bound underestimated escaped JSON")
	}
	budget = maxCacheEntryBytes
	if !cacheValueFits(reflect.ValueOf(doc), &budget) {
		t.Fatal("small analysis exceeds cache bound")
	}
}

func equalNativeJSON(a, b model.Document) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && bytes.Equal(left, right)
}
