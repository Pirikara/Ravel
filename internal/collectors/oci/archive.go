package oci

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Pirikara/Ravel/internal/model"
)

const (
	maxArchiveBytes   = 8 << 30
	maxExtractedBytes = 4 << 30
	maxArchiveEntries = 10000
)

var archiveBlobName = regexp.MustCompile(`^blobs/sha256/[0-9a-f]{64}$`)

// CollectArchive reads an OCI layout tar without trusting archive paths or
// extracting files unrelated to the image layout. The temporary layout is
// removed after its referenced blobs have been verified by Collect.
func CollectArchive(archive, project, platform string) (model.Document, error) {
	return Analyzer{}.CollectArchive(archive, project, platform)
}

func (an Analyzer) CollectArchive(archive, project, platform string) (model.Document, error) {
	info, err := os.Lstat(archive)
	if err != nil {
		return model.Document{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxArchiveBytes {
		return model.Document{}, errors.New("image archive must be a regular file within the size limit")
	}
	file, err := os.Open(archive)
	if err != nil {
		return model.Document{}, err
	}
	var prefix [2]byte
	_, readErr := io.ReadFull(file, prefix[:])
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		_ = file.Close()
		return model.Document{}, readErr
	}
	if prefix != [2]byte{0x1f, 0x8b} {
		_ = file.Close()
		return an.collectPlainArchive(archive, project, platform)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return model.Document{}, err
	}
	compressed, err := gzip.NewReader(file)
	if err != nil {
		_ = file.Close()
		return model.Document{}, err
	}
	temp, err := os.CreateTemp("", "ravel-image-*.tar")
	if err != nil {
		_ = compressed.Close()
		_ = file.Close()
		return model.Document{}, err
	}
	defer os.Remove(temp.Name())
	copied, copyErr := io.Copy(temp, io.LimitReader(compressed, maxArchiveBytes+1))
	closeTempErr := temp.Close()
	closeGzipErr := compressed.Close()
	closeFileErr := file.Close()
	if copyErr != nil {
		return model.Document{}, copyErr
	}
	if closeTempErr != nil || closeGzipErr != nil || closeFileErr != nil {
		return model.Document{}, errors.New("could not finish reading compressed image archive")
	}
	if copied > maxArchiveBytes {
		return model.Document{}, errors.New("decompressed image archive exceeds size limit")
	}
	doc, err := an.collectPlainArchive(temp.Name(), project, platform)
	if err != nil {
		return model.Document{}, err
	}
	doc.Source = archive
	doc.Sources = []string{archive}
	return doc, nil
}

func (an Analyzer) collectPlainArchive(archive, project, platform string) (model.Document, error) {
	info, err := os.Lstat(archive)
	if err != nil {
		return model.Document{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxArchiveBytes {
		return model.Document{}, errors.New("OCI archive must be a regular tar file within the size limit")
	}
	file, err := os.Open(archive)
	if err != nil {
		return model.Document{}, err
	}
	defer file.Close()
	docker, _, err := walkPlainArchive(file, nil)
	if err != nil {
		return model.Document{}, err
	}
	if docker {
		return an.collectLegacyDockerArchive(archive, project, platform)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return model.Document{}, err
	}
	temp, err := os.MkdirTemp("", "ravel-oci-layout-")
	if err != nil {
		return model.Document{}, err
	}
	defer os.RemoveAll(temp)
	dockerManifestPresent, seen, err := walkPlainArchive(file, func(name string, reader io.Reader, size int64) error {
		path := filepath.Join(temp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		target, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(target, reader, size)
		closeErr := target.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		return nil
	})
	if err != nil {
		return model.Document{}, err
	}
	if dockerManifestPresent {
		return an.collectLegacyDockerArchive(archive, project, platform)
	}
	if !seen["oci-layout"] || !seen["index.json"] {
		if !seen["oci-layout"] && !seen["index.json"] {
			return an.collectLegacyDockerArchive(archive, project, platform)
		}
		return model.Document{}, errors.New("OCI archive lacks oci-layout or index.json")
	}
	doc, err := an.CollectWithCache(temp, project, platform, nil)
	if err != nil {
		return model.Document{}, err
	}
	doc.Source = archive
	doc.Sources = []string{archive}
	return doc, nil
}

// walkPlainArchive validates headers and optionally consumes referenced layout data.
// A metadata-only pass chooses the Docker path before allocating an OCI staging
// directory, so hybrid docker-save archives are not extracted twice.
func walkPlainArchive(file io.Reader, consume func(string, io.Reader, int64) error) (bool, map[string]bool, error) {
	reader := tar.NewReader(file)
	seen := map[string]bool{}
	dockerManifestPresent := false
	var extracted int64
	for entries := 0; ; entries++ {
		if entries >= maxArchiveEntries {
			return false, nil, errors.New("OCI archive has too many entries")
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, nil, err
		}
		name, err := cleanTarPath(header.Name)
		if err != nil {
			return false, nil, err
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return false, nil, fmt.Errorf("unsupported OCI archive entry: %s", name)
		}
		if name == "manifest.json" {
			dockerManifestPresent = true
			continue // A Docker save manifest names the blobs actually stored in the archive.
		}
		if name != "oci-layout" && name != "index.json" && !archiveBlobName.MatchString(name) {
			continue // optional layout files are not needed for this scan
		}
		if seen[name] {
			return false, nil, fmt.Errorf("duplicate OCI archive entry: %s", name)
		}
		seen[name] = true
		limit := int64(maxLayerBytes)
		if name == "oci-layout" || name == "index.json" {
			limit = maxMetadataBytes
		}
		if header.Size < 0 || header.Size > limit || extracted > maxExtractedBytes-header.Size {
			return false, nil, errors.New("OCI archive extraction limit exceeded")
		}
		extracted += header.Size
		if consume != nil {
			if err := consume(name, reader, header.Size); err != nil {
				return false, nil, err
			}
		}
	}
	return dockerManifestPresent, seen, nil
}
