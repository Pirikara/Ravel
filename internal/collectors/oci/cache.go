package oci

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
)

const (
	imageCacheVersion  = 1
	maxCacheEntryBytes = 64 << 20
	imageCacheBudget   = 512 << 20
)

// AnalysisCache stores successful native image analyses. Cache errors are
// treated as misses; scanning does not depend on a writable cache directory.
type AnalysisCache struct {
	directory string
	buildID   string
	OnHit     func()
}

var executableDigest = sync.OnceValues(func() (string, error) {
	name, err := os.Executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
})

// NewAnalysisCache defaults to the current user's cache directory. The binary
// digest invalidates entries for every build, including modified development
// builds and dependency updates with an unchanged application version string.
func NewAnalysisCache(directory string) *AnalysisCache {
	if directory == "" {
		directory = os.Getenv("RAVEL_CACHE_DIR")
	}
	if directory == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return nil
		}
		directory = filepath.Join(base, "ravel")
	}
	build, err := executableDigest()
	if err != nil {
		return nil
	}
	return &AnalysisCache{directory: filepath.Join(directory, "images-v1"), buildID: build}
}

type imageCacheKey struct {
	Version                                         int
	Build, Kind, Content, Project, Platform, Source string
}

type imageCacheEntry struct {
	cache *AnalysisCache
	key   string
}

type imageCacheRecord struct {
	Version  int            `json:"version"`
	Key      string         `json:"key"`
	Document model.Document `json:"document"`
}

func (c *AnalysisCache) entry(kind, content, project, platform, source string) imageCacheEntry {
	if c == nil {
		return imageCacheEntry{}
	}
	data, _ := json.Marshal(imageCacheKey{imageCacheVersion, c.buildID, kind, content, project, platform, source})
	digest := sha256.Sum256(data)
	return imageCacheEntry{c, hex.EncodeToString(digest[:])}
}

func (entry imageCacheEntry) load() (model.Document, bool) {
	if entry.cache == nil {
		return model.Document{}, false
	}
	root, err := os.OpenRoot(entry.cache.directory)
	if err != nil {
		return model.Document{}, false
	}
	defer root.Close()
	name := entry.key + ".json.gz"
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCacheEntryBytes {
		return model.Document{}, false
	}
	f, err := root.Open(name)
	if err != nil {
		return model.Document{}, false
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return model.Document{}, false
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: maxCacheEntryBytes + 1}
	decoder := json.NewDecoder(limited)
	var record imageCacheRecord
	if err := decoder.Decode(&record); err != nil {
		return model.Document{}, false
	}
	// Read to EOF as well: this checks the gzip checksum and rejects truncation,
	// concatenated JSON documents, and oversized expanded entries.
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF || limited.N <= 0 || record.Version != imageCacheVersion || record.Key != entry.key || record.Document.SchemaVersion != "0.1" || record.Document.Coverage.Manager != "oci" {
		return model.Document{}, false
	}
	return record.Document, true
}

func (entry imageCacheEntry) hit() {
	if entry.cache.OnHit != nil {
		entry.cache.OnHit()
	}
}

func (entry imageCacheEntry) store(doc model.Document) {
	if entry.cache == nil {
		return
	}
	// encoding/json buffers a complete value before writing it. Check a
	// conservative size bound first so cache serialization cannot allocate
	// an unbounded extra document buffer for very large analyses.
	budget := int64(maxCacheEntryBytes - 256)
	if !cacheValueFits(reflect.ValueOf(doc), &budget) {
		return
	}
	dir := entry.cache.directory
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(dir, ".entry-")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	gz := gzip.NewWriter(f)
	bounded := &sizeLimitedWriter{writer: gz, remaining: maxCacheEntryBytes}
	encodeErr := json.NewEncoder(bounded).Encode(imageCacheRecord{imageCacheVersion, entry.key, doc})
	gzipErr := gz.Close()
	closeErr := f.Close()
	if encodeErr != nil || gzipErr != nil || closeErr != nil {
		return
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, entry.key+".json.gz")); err != nil {
		return
	}
	pruneImageCache(dir, imageCacheBudget)
}

// Bound the total across binary revisions, not just the running build. A
// concurrent writer can temporarily exceed this best-effort disk budget.
func pruneImageCache(dir string, budget int64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type file struct {
		name     string
		size     int64
		modified time.Time
	}
	var files []file
	var total int64
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".entry-") {
			if info, err := entry.Info(); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > 24*time.Hour {
				_ = os.Remove(filepath.Join(dir, name))
			}
			continue
		}
		if !strings.HasSuffix(name, ".json.gz") || !sha256Digest.MatchString("sha256:"+strings.TrimSuffix(name, ".json.gz")) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, file{name, info.Size(), info.ModTime()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].modified.Before(files[j].modified) })
	for _, f := range files {
		if total <= budget {
			break
		}
		if os.Remove(filepath.Join(dir, f.name)) == nil {
			total -= f.size
		}
	}
}

// Bound JSON string escaping and field overhead without making another copy
// of the document. Unknown future model types simply bypass the cache.
func cacheValueFits(v reflect.Value, budget *int64) bool {
	*budget -= 32
	if *budget < 0 {
		return false
	}
	switch v.Kind() {
	case reflect.String:
		*budget -= int64(v.Len()) * 6
	case reflect.Struct:
		for i := range v.NumField() {
			*budget -= int64(len(v.Type().Field(i).Name))*6 + 64
			if !cacheValueFits(v.Field(i), budget) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if !cacheValueFits(v.Index(i), budget) {
				return false
			}
		}
	case reflect.Pointer:
		if !v.IsNil() {
			return cacheValueFits(v.Elem(), budget)
		}
	case reflect.Bool, reflect.Int, reflect.Int64, reflect.Uint, reflect.Uint64:
	default:
		return false
	}
	return *budget >= 0
}

func archiveContentDigest(name string) (string, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxArchiveBytes {
		return "", fmt.Errorf("image archive must be a regular file within the size limit")
	}
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxArchiveBytes+1))
	if err != nil {
		return "", err
	}
	if n != info.Size() {
		return "", fmt.Errorf("image archive changed while reading")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CollectArchiveWithCache hashes archive bytes even on a hit. Names, sizes and
// modification times alone never establish that an input is unchanged.
func CollectArchiveWithCache(archive, project, platform string, cache *AnalysisCache) (model.Document, error) {
	return Analyzer{}.CollectArchiveWithCache(archive, project, platform, cache)
}

func (an Analyzer) CollectArchiveWithCache(archive, project, platform string, cache *AnalysisCache) (model.Document, error) {
	return an.collectCachedArchive(archive, project, platform, archive, cache)
}

func (an Analyzer) collectCachedArchive(archive, project, platform, source string, cache *AnalysisCache) (model.Document, error) {
	if an.cache(cache) == nil {
		return an.CollectArchive(archive, project, platform)
	}
	digest, err := archiveContentDigest(archive)
	if err != nil {
		return model.Document{}, err
	}
	entry := cache.entry("archive", digest, project, platform, source)
	if doc, ok := entry.load(); ok {
		entry.hit()
		return doc, nil
	}
	doc, err := an.CollectArchive(archive, project, platform)
	if err != nil {
		return model.Document{}, err
	}
	doc.Source, doc.Sources = source, []string{source}
	// Only persist if analysis consumed an unchanged input snapshot.
	if after, err := archiveContentDigest(archive); err == nil && after == digest {
		entry.store(doc)
	}
	return doc, nil
}

func verifyCachedLayers(layout string, layers []descriptor) error {
	for _, layer := range layers {
		file, err := blobPath(layout, layer)
		if err != nil {
			return err
		}
		if layer.Size < 0 || layer.Size > maxLayerBytes {
			return fmt.Errorf("invalid OCI layer size")
		}
		digest, err := archiveContentDigest(file)
		if err != nil {
			return err
		}
		if "sha256:"+digest != layer.Digest {
			return fmt.Errorf("OCI blob digest mismatch")
		}
	}
	return nil
}
