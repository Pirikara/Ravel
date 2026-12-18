package oci

import (
	"bytes"
	"encoding/hex"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

func recordDPKGOwners(doc *model.Document, owners common.FileOwners, files map[string]dpkgFileListState, limited, mainStatus bool) {
	if len(owners) == 0 {
		return
	}
	index := installedDPKG(doc)
	if len(index) == 0 {
		return
	}
	if limited {
		clear(owners)
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "standalone_elf_ownership_scan_limited", Name: "dpkg"})
		return
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if mainStatus && strings.HasPrefix(name, "var/lib/dpkg/status.d/") {
			continue
		}
		base := strings.TrimSuffix(name, path.Ext(name))
		if _, ok := files[base+".list"]; ok && strings.HasSuffix(name, ".md5sums") {
			continue
		}
		matches := index.matches(name)
		if len(matches) == 0 || len(matches) == 1 && matches[0].Context == "metadata=dpkg-control-record" {
			continue
		}
		recordDPKGPackage(owners, files, base, matches)
	}
}

// Some minimal images retain checksums without a list. When both survive,
// require the checksum path to appear in the same package's final list.
func recordDPKGPackage(owners common.FileOwners, files map[string]dpkgFileListState, base string, matches []model.Component) {
	list, listed := files[base+".list"]
	paths := map[string]model.Evidence{}
	evidence := func(state dpkgFileListState, suffix string, line int) model.Evidence {
		return model.Evidence{Collector: "dpkg-file-list", InputPath: "oci:" + state.layer + "!/" + base + suffix, InputDigest: "sha256:" + state.digest, Line: line}
	}
	record := func(name, digest string, ev model.Evidence) {
		if len(matches) > 1 {
			owners[name].Ambiguous = true
			return
		}
		owners.Record(name, matches[0].ID, digest, ev)
	}
	line := 0
	for raw := range bytes.Lines(list.data) {
		line++
		name := string(bytes.TrimRight(raw, "\r\n"))
		if owners[name] != nil {
			paths[name] = evidence(list, ".list", line)
		}
	}
	if listed && len(paths) == 0 {
		return
	}
	sums := files[base+".md5sums"]
	line = 0
	verified := map[string]bool{}
	for raw := range bytes.Lines(sums.data) {
		line++
		raw = bytes.TrimRight(raw, "\r\n")
		if len(raw) <= 34 || raw[32] != ' ' || (raw[33] != ' ' && raw[33] != '*') {
			continue
		}
		name := "/" + string(raw[34:])
		if owners[name] == nil {
			continue
		}
		if _, ok := paths[name]; listed && !ok {
			continue
		}
		if _, err := hex.DecodeString(string(raw[:32])); err != nil {
			continue
		}
		verified[name] = true
		record(name, "md5:"+strings.ToLower(string(raw[:32])), evidence(sums, ".md5sums", line))
	}
	for name, ev := range paths {
		if !verified[name] {
			record(name, "", ev)
		}
	}
}
