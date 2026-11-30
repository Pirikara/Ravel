package quality

import (
	"encoding/hex"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

var digestLengths = map[string]int{
	"MD5": 32, "SHA1": 40, "SHA224": 56, "SHA256": 64, "SHA384": 96, "SHA512": 128,
	"SHA3256": 64, "SHA3384": 96, "SHA3512": 128,
	"BLAKE2B256": 64, "BLAKE2B384": 96, "BLAKE2B512": 128, "BLAKE3": 64, "ADLER32": 8,
}

// componentAttributes applies the same semantic checks to a primary component
// and an inventory component. Identity indexing is handled separately.
func (r *Result) componentAttributes(c object, path, id string, development map[string]bool) {
	version, purl := str(c["version"]), str(c["purl"])
	if r.Format == "spdx-json" {
		version = str(c["versionInfo"])
	}
	if !known(version) {
		r.add("warning", "component_version_unknown", path, "An exact package version is unavailable")
	}
	if r.Format == "spdx-json" {
		for _, v := range arr(c["externalRefs"]) {
			ref := obj(v)
			if ref["referenceType"] == "purl" {
				purl = str(ref["referenceLocator"])
			}
		}
	}
	if purl != "" {
		if _, err := packageurl.FromString(purl); err != nil {
			r.add("error", "purl_invalid", path, "PURL cannot be parsed")
		}
	}
	hashes := arr(c["hashes"])
	if r.Format == "spdx-json" {
		hashes = arr(c["checksums"])
	}
	if len(hashes) == 0 {
		r.add("warning", "component_hash_unknown", path, "No component/archive checksum is recorded; an input evidence digest is not a substitute")
	}
	for _, rawHash := range hashes {
		h := obj(rawHash)
		alg, value := str(h["alg"]), str(h["content"])
		if r.Format == "spdx-json" {
			alg, value = str(h["algorithm"]), str(h["checksumValue"])
		}
		length := digestLengths[strings.ReplaceAll(strings.ToUpper(alg), "-", "")]
		_, decodeErr := hex.DecodeString(value)
		if !known(alg) || value == "" || decodeErr != nil || length > 0 && len(value) != length {
			r.add("error", "component_hash_invalid", path, "Checksum encoding or length does not match its algorithm")
		} else if length == 0 {
			r.add("warning", "component_hash_algorithm_unknown", path, "Checksum algorithm length is not checked by this profile")
		}
	}
	licenses := arr(c["licenses"])
	if r.Format == "spdx-json" {
		if known(str(c["licenseDeclared"])) {
			licenses = []any{c["licenseDeclared"]}
		}
	}
	if len(licenses) == 0 {
		r.add("warning", "component_license_unknown", path, "License metadata is unknown or not included; no license conclusion is inferred")
	}
	hasSource := known(str(obj(c["supplier"])["name"]))
	if r.Format == "spdx-json" {
		hasSource = known(str(c["supplier"])) || spdxRepository(c)
	}
	if r.Format == "cyclonedx-json" {
		for _, v := range arr(c["externalReferences"]) {
			ref := obj(v)
			if ref["type"] == "vcs" && repositoryURL(str(ref["url"])) {
				hasSource = true
			}
		}
	}
	if r.Format == "ravel-json" {
		hasSource = hasSource || development[id]
	}
	if !hasSource {
		r.add("warning", "component_supplier_or_source_unknown", path, "Neither a supplier declaration nor a usable source-repository description is available")
	}
}
