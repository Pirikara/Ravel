package oci

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/python"
	"github.com/Pirikara/Ravel/internal/model"
)

// Optional evidence has its own budget. Exhaustion must neither evict
// installed packages nor allow a partial index to imply unique ownership.
const maxPythonBundleBytes = 64 << 20
const maxPythonBundleFiles = 2 * maxPythonMetadataFiles

type pythonBundleLayer struct {
	files   map[string][]byte
	used    int
	limited bool
}

func isPythonBundlePath(name string) bool {
	if strings.HasSuffix(name, ".dist-info/RECORD") {
		return python.IsInstalledMetadataPath(path.Dir(name) + "/METADATA")
	}
	return pythonBundleSite(name) != ""
}

func pythonBundleSite(name string) string {
	if !strings.HasSuffix(name, ".dist-info/METADATA") {
		return ""
	}
	dir := path.Dir(path.Dir(name))
	for p := dir; p != "."; p = path.Dir(p) {
		if path.Base(p) == "site-packages" || path.Base(p) == "dist-packages" {
			if p == dir {
				return ""
			}
			return p
		}
	}
	return ""
}

func (b *pythonBundleLayer) read(r *tar.Reader, h *tar.Header, name string) error {
	if b.limited {
		return nil
	}
	if b.files == nil {
		b.files = map[string][]byte{}
	}
	if _, dup := b.files[name]; dup || len(b.files) >= maxPythonBundleFiles || h.Size > maxPythonBundleBytes-int64(b.used) {
		b.limited = true
		return nil
	}
	limit := int64(python.MaxInstalledMetadataBytes)
	if path.Base(name) == "RECORD" {
		limit = maxMetadataBytes
	}
	if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA || h.Size > limit {
		// A replacement must shadow any previously captured file.
		b.files[name] = nil
		return nil
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	b.used += len(data)
	b.files[name] = data
	return nil
}

func pythonBundleLimitExceeded(files map[string]databaseState) bool {
	if len(files) > maxPythonBundleFiles {
		return true
	}
	total := 0
	for _, f := range files {
		total += len(f.data)
	}
	return total > maxPythonBundleBytes
}

type pythonClaim struct {
	ownerID, ownerName string
	evidence           model.Evidence
	valid              bool
}

// RECORD paths are relative to the owning installation's site directory.
// Compare them only to final image entries, never to host filesystem paths.
func linkPythonBundles(doc *model.Document, project string, installed []python.InstalledRecord, files map[string]databaseState) {
	sites := map[string]string{}
	needed := map[string]bool{}
	var names []string
	for name := range files {
		if site := pythonBundleSite(name); site != "" {
			names = append(names, name)
			sites[name] = site
			needed[site] = true
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	claims := map[string]pythonClaim{}
	// A malformed row could hide a second claimant in the same environment.
	// Other installations (including separate virtualenvs) remain independent.
	incomplete := map[string]bool{}
	for _, owner := range installed {
		if !strings.HasSuffix(owner.MetadataPath, ".dist-info/METADATA") {
			continue
		}
		dir := path.Dir(owner.MetadataPath)
		site := path.Dir(dir)
		if !needed[site] {
			continue
		}
		record := dir + "/RECORD"
		state, ok := files[record]
		if ok && state.data == nil {
			incomplete[site] = true
		}
		if !ok || !bytes.Contains(state.data, []byte(".dist-info/METADATA")) {
			continue
		}
		digest := sha256.Sum256(state.data)
		proof := model.Evidence{InputPath: "oci:" + state.layer + "!/" + record, Collector: "python-dist-info", Method: "installed-record", InputDigest: "sha256:" + hex.EncodeToString(digest[:])}
		r := csv.NewReader(bytes.NewReader(state.data))
		r.FieldsPerRecord = 3
		r.ReuseRecord = true
		for {
			row, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				incomplete[site] = true
				break
			}
			if !strings.HasSuffix(row[0], ".dist-info/METADATA") {
				continue
			}
			name := site + "/" + row[0]
			child := files[name]
			if sites[name] != site {
				continue
			}
			if _, dup := claims[name]; dup {
				claims[name] = pythonClaim{}
				continue
			}
			hash := sha256.Sum256(child.data)
			proof.Line, _ = r.FieldPos(0)
			valid := len(child.data) > 0 && row[1] == "sha256="+base64.RawURLEncoding.EncodeToString(hash[:]) && row[2] == strconv.Itoa(len(child.data))
			claims[name] = pythonClaim{ownerID: owner.Component.ID, ownerName: owner.Component.Name, evidence: proof, valid: valid}
		}
	}
	for _, name := range names {
		claim := claims[name]
		if !claim.valid || incomplete[sites[name]] {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_vendor_metadata_unverified", Name: name})
			continue
		}
		child := files[name]
		vendor, err := collectPythonVendor(child.data, "oci:"+child.layer+"!/"+name, project, name, claim.ownerName, claim.ownerID, claim.evidence)
		if err != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "python_vendor_metadata_unverified", Name: name})
			continue
		}
		doc.Components = append(doc.Components, vendor.Components...)
		doc.Edges = append(doc.Edges, vendor.Edges...)
		doc.Development = append(doc.Development, vendor.Development...)
		doc.Coverage.Issues = append(doc.Coverage.Issues, vendor.Coverage.Issues...)
	}
}
