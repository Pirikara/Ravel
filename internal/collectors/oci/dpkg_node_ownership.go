package oci

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/npm"
	"github.com/Pirikara/Ravel/internal/model"
)

const (
	maxDPKGInfoListBytes      = 32 << 20
	maxDPKGInfoLineBytes      = 1 << 20
	maxDPKGInfoListLayerBytes = 64 << 20
	maxDPKGInfoListFiles      = 10000
	maxDPKGNodeOwnedPaths     = 100000
)

type dpkgFileListState struct {
	data   []byte
	paths  map[string]int
	digest string
	layer  string
}

func isDPKGInfoListPath(name string) bool {
	if path.Clean(name) != name || path.Dir(name) != "var/lib/dpkg/info" || !strings.HasSuffix(name, ".list") {
		return false
	}
	packageName := strings.TrimSuffix(path.Base(name), ".list")
	if packageName == "" || strings.ContainsAny(packageName, "/\\\x00\r\n") {
		return false
	}
	return true
}

func isDPKGChecksumPath(name string) bool {
	dir := path.Dir(name)
	return (dir == "var/lib/dpkg/info" || dir == "var/lib/dpkg/status.d") && path.Clean(name) == name && strings.HasSuffix(name, ".md5sums") && path.Base(name) != ".md5sums"
}

var errDPKGInfoLineLimit = errors.New("dpkg file record exceeds the size limit")

// File lists can precede the ELF in this layer or an earlier layer.
func readDPKGFileList(input io.Reader, size int64, checksums bool) (dpkgFileListState, error) {
	data := make([]byte, size)
	if _, err := io.ReadFull(input, data); err != nil {
		return dpkgFileListState{}, err
	}
	sum := sha256.Sum256(data)
	state := dpkgFileListState{data: data, digest: hex.EncodeToString(sum[:])}
	lineNumber := 0
	for line := range bytes.Lines(data) {
		if len(line) > maxDPKGInfoLineBytes {
			return dpkgFileListState{}, errDPKGInfoLineLimit
		}
		if checksums {
			continue
		}
		lineNumber++
		line = bytes.TrimRight(line, "\r\n")
		if !bytes.HasPrefix(line, []byte("/usr/share/nodejs/")) {
			continue
		}
		name := string(line[1:])
		if npm.IsSystemNodePackagePath(name) {
			if state.paths == nil {
				state.paths = map[string]int{}
			}
			state.paths[name] = lineNumber
		}
	}
	return state, nil
}

type dpkgIndex map[string][]model.Component

func installedDPKG(doc *model.Document) dpkgIndex {
	byPackage := dpkgIndex{}
	for _, component := range doc.Components {
		if strings.HasPrefix(component.ID, "dpkg:") {
			byPackage[component.Name] = append(byPackage[component.Name], component)
		}
	}
	return byPackage
}

func (byPackage dpkgIndex) matches(name string) []model.Component {
	packageName := strings.TrimSuffix(path.Base(name), path.Ext(name))
	arch := ""
	if index := strings.LastIndexByte(packageName, ':'); index >= 0 {
		arch = packageName[index+1:]
		packageName = packageName[:index]
	}
	matches := []model.Component{}
	for _, component := range byPackage[packageName] {
		if arch == "" || component.Platform == arch {
			matches = append(matches, component)
		}
	}
	// A metadata-only record cannot establish an installed owner. Keep
	// ambiguous multi-arch matches ambiguous even when just one has Status.
	if len(matches) == 1 && matches[0].Context != "status=installed" {
		return nil
	}
	return matches
}

func linkSystemNodeOwners(doc *model.Document, records []npm.InstalledRecord, lists map[string]dpkgFileListState, limited bool) {
	byPackage := installedDPKG(doc)
	type owner struct {
		id       string
		evidence model.Evidence
	}
	byPath := map[string][]owner{}
	names := make([]string, 0, len(lists))
	for name := range lists {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		state := lists[name]
		if len(state.paths) == 0 {
			continue
		}
		matches := byPackage.matches(name)
		if len(matches) != 1 {
			continue
		}
		for nodePath, line := range state.paths {
			evidence := model.Evidence{Collector: "dpkg-file-list", InputPath: "oci:" + state.layer + "!/" + name, InputDigest: "sha256:" + state.digest, Line: line, Method: "installed-file-ownership"}
			byPath[nodePath] = append(byPath[nodePath], owner{id: matches[0].ID, evidence: evidence})
		}
	}
	systemRecords := false
	for _, record := range records {
		if !npm.IsSystemNodePackagePath(record.MetadataPath) {
			continue
		}
		systemRecords = true
		candidates := byPath[record.MetadataPath]
		if len(candidates) != 1 {
			code := "node_system_owner_unresolved"
			if len(candidates) > 1 {
				code = "node_system_owner_ambiguous"
			}
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: record.Component.Name})
			continue
		}
		candidate := candidates[0]
		linked := false
		for i := range doc.Edges {
			if doc.Edges[i].From == "root" && doc.Edges[i].To == record.Component.ID && doc.Edges[i].Kind == "installed" {
				doc.Edges[i].From = candidate.id
				doc.Edges[i].Kind = "embedded"
				doc.Edges[i].Evidence = candidate.evidence
				linked = true
				break
			}
		}
		if !linked {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_system_owner_unresolved", Name: record.Component.Name})
			continue
		}
		for i := range doc.Components {
			if doc.Components[i].ID == record.Component.ID {
				doc.Components[i].Evidence = append(doc.Components[i].Evidence, candidate.evidence)
				break
			}
		}
	}
	if limited && systemRecords {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "node_system_ownership_scan_limited"})
	}
}
