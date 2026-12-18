package oci

import (
	"crypto/fips140"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// dpkg and apk-tools record legacy checksums. Compare those while the layer
// bytes are available, but keep SHA-256 as the evidence digest in the SBOM.
func (b *elfBinaryState) recordLegacyDigests(data []byte) {
	if fips140.Enabled() {
		return
	}
	m := md5.Sum(data)
	s := sha1.Sum(data)
	b.md5 = "md5:" + hex.EncodeToString(m[:])
	b.sha1 = "sha1:" + hex.EncodeToString(s[:])
}

func elfOwnerRequests(binaries map[string]elfBinaryState, aliases map[string]bool) common.FileOwners {
	owners := common.FileOwners{}
	for name, b := range binaries {
		// A file owner cannot establish which of several linked build
		// packages it represents. Embedded module inventories are independent.
		if len(b.notes) != 1 && b.document.Coverage.Manager != "standalone-elf" {
			continue
		}
		owner := &common.FileOwner{}
		owners["/"+name] = owner
		if alias, ok := strings.CutPrefix(name, "usr/"); ok {
			top, _, _ := strings.Cut(alias, "/")
			if _, occupied := binaries[alias]; aliases[top] && !occupied {
				owners["/"+alias] = owner
			}
		}
	}
	return owners
}

func (b elfBinaryState) fileDigest(recorded, sha256 string) string {
	switch {
	case strings.HasPrefix(recorded, "md5:"):
		return b.md5
	case strings.HasPrefix(recorded, "sha1:"):
		return b.sha1
	case strings.HasPrefix(recorded, "sha256:"):
		return sha256
	case strings.HasPrefix(recorded, "sha256-160:") && len(sha256) == len("sha256:")+64:
		return "sha256-160:" + strings.TrimPrefix(sha256, "sha256:")[:40]
	}
	return ""
}

// Reconcile after all layers and databases. A path alone does not prove
// that the final bytes still belong to the installed package.
func resolveELFOwners(doc *model.Document, binaries map[string]elfBinaryState, owners common.FileOwners) {
	if len(owners) == 0 {
		return
	}
	index := map[string]int{}
	for i, c := range doc.Components {
		index[c.ID] = i
	}
	for _, name := range slices.Sorted(maps.Keys(binaries)) {
		o := owners["/"+name]
		if o == nil {
			continue
		}
		if o.Ambiguous {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "standalone_elf_owner_ambiguous", Name: name})
			continue
		}
		i, ok := index[o.ID]
		if !ok {
			continue
		}
		b := binaries[name]
		var ev []model.Evidence
		if len(b.notes) == 1 {
			ev = []model.Evidence{b.notes[0].evidence}
		} else {
			ev = b.document.Components[0].Evidence
		}
		digest := b.fileDigest(o.Digest, ev[0].InputDigest)
		if digest == "" || digest != o.Digest {
			code := "standalone_elf_owner_unverified"
			if digest != "" {
				code = "standalone_elf_digest_mismatch"
			}
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: name, Scope: o.ID})
			if len(b.notes) == 1 {
				b.notes[0].owner = &o.Evidence
			} else {
				b.document.Components[0].Evidence = append(ev, o.Evidence)
			}
			continue
		}
		match := o.Evidence
		match.Method = "matched-file-digest"
		c := &doc.Components[i]
		c.Evidence = append(c.Evidence, match)
		c.Evidence = append(c.Evidence, ev...)
		if len(b.notes) == 1 {
			b.notes = nil
		} else {
			b.document = model.Document{}
		}
		binaries[name] = b
	}
}
