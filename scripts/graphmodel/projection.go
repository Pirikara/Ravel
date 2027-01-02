package graphmodel

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/export"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
	"github.com/Pirikara/Ravel/internal/sbomschema"
)

// Compare bags of facts keyed by occurrence, never by name or PURL. Duplicate
// output records must remain visible. Only native edge roles can collapse.
type facts []string

func (f *facts) add(fields ...string) {
	*f = append(*f, strings.Join(fields, "\x00"))
}

func (f facts) check(t *testing.T, mask int, format string, want facts) {
	t.Helper()
	slices.Sort(f)
	slices.Sort(want)
	for len(f) > 0 && len(want) > 0 && f[0] == want[0] {
		f, want = f[1:], want[1:]
	}
	if len(f)+len(want) > 0 {
		t.Fatalf("mask=%#x: projection %s first difference got %q want %q", mask, format, f[:min(len(f), 1)], want[:min(len(want), 1)])
	}
}

func spdxID(id string) string {
	return fmt.Sprintf("SPDXRef-Package-%x", sha256.Sum256([]byte(id)))
}

// These models contain flat, unpatched packages, with at most one download
// URL per occurrence. A conditional declaration is not an unconditional edge.
func nativeFacts(doc model.Document, spdx bool) facts {
	var f facts
	ids := map[string]string{"root": "root"}
	if spdx {
		ids["root"] = "SPDXRef-Root"
	}
	f.add("root", ids["root"])
	for _, c := range doc.Components {
		id := c.ID
		if spdx {
			id = spdxID(c.ID)
		}
		ids[c.ID] = id
		f.add("package", id, c.Name, c.Version)
		if c.PURL != "" {
			f.add("purl", id, c.PURL)
		}
		for _, h := range c.Hashes {
			alg := h.Alg
			if spdx {
				alg = strings.ReplaceAll(alg, "-", "")
			}
			f.add("hash", id, alg, h.Content)
		}
		if !spdx && c.Platform != "" {
			f.add("platform", id, c.Platform)
		}
	}
	for _, o := range doc.Origins {
		switch o.Kind {
		case "download_url":
			if spdx {
				f.add("download", ids[o.Occurrence], o.SafeURL)
			} else {
				f.add("distribution", ids[o.Occurrence], o.SafeURL)
			}
		case "declared_registry":
			if !spdx {
				f.add("distribution", ids[o.Occurrence], o.SafeURL)
			}
			f.add("registry", ids[o.Occurrence], o.SafeURL)
		}
	}
	seen := map[[2]string]bool{}
	conditions := map[[4]string]bool{}
	for _, e := range doc.Edges {
		if e.Condition != "" {
			key := [4]string{ids[e.From], ids[e.To], e.Kind, e.Condition}
			if !conditions[key] {
				f.add("conditional", key[0], key[1], key[2], key[3])
				conditions[key] = true
			}
			continue
		}
		pair := [2]string{e.From, e.To}
		if !seen[pair] {
			f.add("edge", ids[e.From], ids[e.To])
			seen[pair] = true
		}
	}
	return f
}

func decode(t *testing.T, mask int, format string, raw []byte, err error, dst any, validate bool) {
	t.Helper()
	if err == nil {
		err = json.Unmarshal(raw, dst)
	}
	if err == nil && validate {
		var tree any
		if err = json.Unmarshal(raw, &tree); err == nil {
			err = sbomschema.Validate(format, tree)
		}
	}
	if err != nil {
		t.Fatalf("mask=%#x: %s: %v", mask, format, err)
	}
}

func checkProjection(t *testing.T, mask int, doc model.Document, validate bool) {
	t.Helper()
	if validate {
		if err := sbommeta.Stamp(&doc, "test", "scan", nil, model.Contact{}, ""); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(doc)
		var decoded model.Document
		decode(t, mask, "ravel-json", raw, err, &decoded, true)
		if !slices.Equal(doc.Edges, decoded.Edges) || !slices.Equal(doc.Origins, decoded.Origins) ||
			doc.Coverage.GraphState != decoded.Coverage.GraphState || !slices.Equal(doc.Coverage.Issues, decoded.Coverage.Issues) {
			t.Fatalf("mask=%#x: native JSON lost edges, origins or diagnostics", mask)
		}
		nativeFacts(decoded, false).check(t, mask, "ravel-json", nativeFacts(doc, false))
	}
	checkCycloneDX(t, mask, doc, validate, nativeFacts(doc, false))
	checkSPDX(t, mask, doc, validate, nativeFacts(doc, true))
}

func checkCycloneDX(t *testing.T, mask int, doc model.Document, validate bool, want facts) {
	t.Helper()
	var bom struct {
		Metadata struct {
			Component struct {
				Ref        string `json:"bom-ref"`
				Properties []struct{ Name, Value string }
			}
		}
		Components []struct {
			Ref                 string `json:"bom-ref"`
			Name, Version, PURL string
			Hashes              []model.Hash
			Properties          []struct{ Name, Value string }
			ExternalReferences  []struct{ Type, URL string }
		}
		Compositions []struct {
			Aggregate    string
			Dependencies []string
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	raw, err := export.CycloneDX(doc)
	decode(t, mask, "cyclonedx-json", raw, err, &bom, validate)
	var cdx facts
	cdx.add("root", bom.Metadata.Component.Ref)
	conditional := map[string]bool{}
	readConditional := func(from string, properties []struct{ Name, Value string }) {
		for _, p := range properties {
			if p.Name != "ravel:conditionalEdge" {
				continue
			}
			var detail struct{ To, Kind, Condition string }
			if err := json.Unmarshal([]byte(p.Value), &detail); err != nil || detail.Condition == "" {
				t.Fatalf("mask=%#x: projection cyclonedx-json invalid conditional edge %q", mask, p.Value)
			}
			cdx.add("conditional", from, detail.To, detail.Kind, detail.Condition)
			conditional[from] = true
		}
	}
	readConditional(bom.Metadata.Component.Ref, bom.Metadata.Component.Properties)
	refs := map[string]bool{"root": true}
	for _, c := range bom.Components {
		if c.Ref == "" || refs[c.Ref] {
			t.Fatalf("mask=%#x: projection invalid or duplicate CycloneDX ID %q", mask, c.Ref)
		}
		refs[c.Ref] = true
		readConditional(c.Ref, c.Properties)
		cdx.add("package", c.Ref, c.Name, c.Version)
		if c.PURL != "" {
			cdx.add("purl", c.Ref, c.PURL)
		}
		for _, h := range c.Hashes {
			cdx.add("hash", c.Ref, h.Alg, h.Content)
		}
		for _, p := range c.Properties {
			switch p.Name {
			case "ravel:platform":
				cdx.add("platform", c.Ref, p.Value)
			case "ravel:declaredRegistry":
				cdx.add("registry", c.Ref, p.Value)
			}
		}
		for _, ref := range c.ExternalReferences {
			if ref.Type == "distribution" {
				cdx.add("distribution", c.Ref, ref.URL)
			}
		}
	}
	coverage := make(map[string]string)
	for _, group := range bom.Compositions {
		if len(group.Dependencies) == 0 {
			t.Fatalf("mask=%#x: projection cyclonedx-json incorrect completeness: empty scope", mask)
		}
		for _, ref := range group.Dependencies {
			if _, seen := coverage[ref]; seen || !refs[ref] {
				t.Fatalf("mask=%#x: projection cyclonedx-json incorrect completeness: duplicate or unknown ref %q", mask, ref)
			}
			coverage[ref] = group.Aggregate
		}
	}
	for ref := range refs {
		expected := "unknown"
		switch {
		case doc.Coverage.GraphState == "partial" || conditional[ref]:
			expected = "incomplete"
		case doc.Coverage.GraphState == "complete_for_scope":
			expected = "complete"
		}
		if coverage[ref] != expected {
			t.Fatalf("mask=%#x: projection cyclonedx-json incorrect completeness for %s: got %q want %q", mask, ref, coverage[ref], expected)
		}
	}
	for _, d := range bom.Dependencies {
		if conditional[d.Ref] && len(d.DependsOn) == 0 {
			t.Fatalf("mask=%#x: projection cyclonedx-json conditional source reported as a leaf", mask)
		}
		if !refs[d.Ref] {
			t.Fatalf("mask=%#x: projection duplicate or unknown ref %q", mask, d.Ref)
		}
		delete(refs, d.Ref)
		for _, to := range d.DependsOn {
			cdx.add("edge", d.Ref, to)
		}
	}
	for id := range conditional {
		delete(refs, id)
	}
	if doc.Coverage.GraphState == "complete_for_scope" && len(refs) > 0 {
		t.Fatalf("mask=%#x: projection missing complete dependency rows %v", mask, refs)
	}
	cdx.check(t, mask, "cyclonedx-json", want)
}

func checkSPDX(t *testing.T, mask int, doc model.Document, validate bool, want facts) {
	t.Helper()
	var out struct {
		DocumentDescribes []string
		Packages          []struct {
			SPDXID, Name, VersionInfo, DownloadLocation, SourceInfo string
			ExternalRefs                                            []struct{ ReferenceType, ReferenceLocator string }
			Checksums                                               []struct{ Algorithm, ChecksumValue string }
		}
		Relationships []struct{ SPDXElementID, RelatedSPDXElement, RelationshipType, Comment string }
	}
	raw, err := export.SPDX23(doc)
	decode(t, mask, "spdx-json", raw, err, &out, validate)
	var spdx facts
	if !slices.Equal(out.DocumentDescribes, []string{"SPDXRef-Root"}) {
		t.Fatalf("mask=%#x: projection invalid SPDX root", mask)
	}
	seen := map[string]bool{}
	for _, p := range out.Packages {
		id := p.SPDXID
		if id == "" || seen[id] {
			t.Fatalf("mask=%#x: projection invalid or duplicate SPDX ID %q", mask, id)
		}
		seen[id] = true
		if id == "SPDXRef-Root" {
			spdx.add("root", id)
			continue
		}
		spdx.add("package", id, p.Name, p.VersionInfo)
		for _, r := range p.ExternalRefs {
			if r.ReferenceType == "purl" {
				spdx.add("purl", id, r.ReferenceLocator)
			}
		}
		for _, h := range p.Checksums {
			spdx.add("hash", id, h.Algorithm, h.ChecksumValue)
		}
		if p.DownloadLocation != "NOASSERTION" {
			spdx.add("download", id, p.DownloadLocation)
		}
		for line := range strings.SplitSeq(p.SourceInfo, "\n") {
			if loc, ok := strings.CutPrefix(line, "Source kind: declared_registry; location: "); ok {
				url, _, _ := strings.Cut(loc, "; ")
				spdx.add("registry", id, url)
			}
		}
	}
	for _, r := range out.Relationships {
		if r.RelationshipType == "OTHER" {
			value, ok := strings.CutPrefix(r.Comment, "ravel:conditionalEdge=")
			var detail struct{ Kind, Condition string }
			if !ok || json.Unmarshal([]byte(value), &detail) != nil || detail.Condition == "" {
				t.Fatalf("mask=%#x: projection spdx-json invalid conditional edge %q", mask, r.Comment)
			}
			spdx.add("conditional", r.SPDXElementID, r.RelatedSPDXElement, detail.Kind, detail.Condition)
			continue
		}
		if r.RelationshipType != "DEPENDS_ON" {
			t.Fatalf("mask=%#x: projection unexpected relationship %+v", mask, r)
		}
		spdx.add("edge", r.SPDXElementID, r.RelatedSPDXElement)
	}
	spdx.check(t, mask, "spdx-json", want)
}
