package python

import (
	"archive/tar"
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// Other projects and OCI exports share these suffixes. Avoid treating every
// tarball found in a repository as a Python distribution.
var ErrNotSdist = errors.New("no Python source distribution metadata")
var sdistFilename = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*-v?[0-9][a-z0-9._+!-]*\.tar\.(gz|bz2)$`)
var distributionName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

func IsSdistName(name string) bool {
	lower := strings.ToLower(name)
	return sdistFilename.MatchString(lower) && !strings.HasSuffix(lower, ".oci.tar.gz") && !strings.HasSuffix(lower, ".docker.tar.gz")
}

// CollectSdist inspects only the root PKG-INFO. No members are extracted,
// and setup scripts and build backends never run.
func CollectSdist(file, project string) (model.Document, error) {
	f, err := os.Open(file)
	if err != nil {
		return model.Document{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return model.Document{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxWheelBytes {
		return model.Document{}, fmt.Errorf("invalid Python source archive or size exceeds %d bytes", maxWheelBytes)
	}
	sum := sha256.New()
	raw := &io.LimitedReader{R: f, N: maxWheelBytes + 1}
	input := bufio.NewReader(io.TeeReader(raw, sum))
	signature, err := input.Peek(3)
	if err != nil {
		return model.Document{}, ErrNotSdist
	}
	var stream io.Reader
	var suffix string
	switch string(signature) {
	case "\x1f\x8b\x08":
		gz, err := gzip.NewReader(input)
		if err != nil {
			return model.Document{}, err
		}
		defer gz.Close()
		stream, suffix = gz, ".tar.gz"
	case "BZh":
		stream, suffix = bzip2.NewReader(input), ".tar.bz2"
	default:
		return model.Document{}, ErrNotSdist
	}
	var inventory archiveInventory
	member, data, err := readSdistMetadata(stream, &inventory)
	if err != nil {
		return model.Document{}, err
	}
	if _, err := io.Copy(io.Discard, input); err != nil {
		return model.Document{}, err
	}
	if raw.N == 0 || maxWheelBytes+1-raw.N != info.Size() {
		return model.Document{}, errors.New("Python source archive size changed during scan")
	}
	headers, ok := parseWheelHeaders(data)
	name, version := singleWheelHeader(headers, "name"), singleWheelHeader(headers, "version")
	root := strings.TrimSuffix(member, "/PKG-INFO")
	stem := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	stem = strings.TrimSuffix(stem, filepath.Ext(stem))
	if !ok || singleWheelHeader(headers, "metadata-version") == "" || !distributionName.MatchString(name) ||
		version == "" || strings.ContainsAny(version, " /\\\r\n\t") ||
		!matchesSdist(root, name, version) || !matchesSdist(stem, name, version) {
		return model.Document{}, errors.New("invalid or inconsistent Python source distribution metadata")
	}
	digest := hex.EncodeToString(sum.Sum(nil))
	const manager = "python-sdist"
	doc := common.NewDocument(file, project, manager, nil)
	ev := model.Evidence{Collector: manager, InputPath: file, InputDigest: "sha256:" + digest, Method: "artifact-inspection"}
	c := model.Component{ID: manager + ":" + common.ID(digest), Hashes: []model.Hash{{Alg: "SHA-256", Content: digest}}, Evidence: []model.Evidence{ev}}
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "artifact_graph_partial"}, model.Issue{Code: "distribution_source_unavailable", Name: name})
	if !strings.HasSuffix(strings.ToLower(file), suffix) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_compression_mismatch"})
	}
	identifyDistribution(&doc, &c, headers, name, version, member, true)
	doc.Components = append(doc.Components, c)
	doc.Origins = append(doc.Origins, model.Origin{Occurrence: c.ID, Kind: "local", Status: "confirmed", Evidence: ev})
	inventory.apply(&doc, root+"/")
	common.Finalize(&doc)
	return doc, nil
}

func matchesSdist(stem, name, version string) bool {
	base, ok := strings.CutSuffix(stem, "-"+version)
	return ok && distributionName.MatchString(base) && normalized(base) == normalized(name)
}

func readSdistMetadata(stream io.Reader, inventory *archiveInventory) (string, []byte, error) {
	limited := &io.LimitedReader{R: stream, N: maxWheelBytes + 1}
	reader := tar.NewReader(limited)
	var root, member string
	var data []byte
	for n := 0; ; n++ {
		h, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}
		if n >= maxWheelEntries {
			return "", nil, errors.New("too many Python source archive entries")
		}
		p := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		if p == "." || p == "" {
			continue
		}
		dir, rel, _ := strings.Cut(p, "/")
		if !fs.ValidPath(p) || strings.ContainsRune(p, '\\') || root != "" && dir != root || rel == "" && h.Typeflag != tar.TypeDir {
			return "", nil, ErrNotSdist
		}
		root = dir
		if inventory.selectMember(p, rel, h.Typeflag == tar.TypeReg) {
			inventory.ReadTar(p, h, reader, common.MaxArchiveDescriptors)
		}
		if rel != "PKG-INFO" {
			continue
		}
		if member != "" || h.Typeflag != tar.TypeReg || h.Size > maxWheelMetadata {
			return "", nil, errors.New("duplicate or invalid Python source metadata")
		}
		member = p
		data, err = io.ReadAll(reader)
		if err != nil {
			return "", nil, err
		}
	}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return "", nil, err
	}
	if limited.N == 0 {
		return "", nil, errors.New("Python source archive exceeds expanded size limit")
	}
	if member == "" {
		return "", nil, ErrNotSdist
	}
	return member, data, nil
}
