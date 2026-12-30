package integration_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

const (
	nodeClient        = "pkg:npm/client@1.0.0"
	pythonClient      = "pkg:pypi/client@1.0.0"
	ancestorCondition = "peer && resolution=ancestor_lookup"
	modelSite         = "opt/venv/lib/python3.12/site-packages/"
	modelModules      = "app/node_modules/"
)

type imageSlot struct {
	file, purl, client string
	body               func(string) []byte
}

// A two-bit digit per slot, in the same order as the Lean table columns.
// The shared name and version must never produce cross-ecosystem edges.
var imageSlots = [...]imageSlot{
	{"var/lib/dpkg/status", "pkg:deb/debian/shared@%s?arch=amd64&distro=debian-12", "", func(v string) []byte {
		return []byte("Package: shared\nStatus: install ok installed\nVersion: " + v + "\nArchitecture: amd64\n\n")
	}},
	{modelModules + "shared/package.json", "pkg:npm/shared@%s", nodeClient, func(v string) []byte {
		return []byte(`{"name":"shared","version":"` + v + `"}`)
	}},
	{modelSite + "shared-%s.dist-info/METADATA", "pkg:pypi/shared@%s", pythonClient, func(v string) []byte {
		return []byte("Metadata-Version: 2.3\nName: shared\nVersion: " + v + "\n")
	}},
	{"usr/local/bundle/specifications/shared-%s.gemspec", "pkg:gem/shared@%s", "", func(v string) []byte {
		return ociTestInstalledRubySpec("shared", v, "ruby")
	}},
	{"app/vendor/composer/installed.json", "pkg:composer/demo/shared@%s", "", func(v string) []byte {
		return []byte(`{"packages":[{"name":"demo/shared","version":"` + v + `","type":"library"}]}`)
	}},
	{"opt/php/.registry/shared.reg", "pkg:generic/pear/pear.php.net/shared@%s", "", func(v string) []byte {
		return pearRecord("shared", "pear.php.net", v)
	}},
}

func (s imageSlot) filename(v string) string { return strings.ReplaceAll(s.file, "%s", v) }

func renderImageLayers(mask int, variant string) []ociTestLayer {
	low := []ociTestEntry{
		{name: "etc/os-release", data: []byte("ID=debian\nVERSION_ID=12\n")},
		{name: modelModules + "client/package.json", data: []byte(`{"name":"client","version":"1.0.0","peerDependencies":{"shared":"*"}}`)},
		{name: modelSite + "client-1.0.0.dist-info/METADATA", data: []byte("Metadata-Version: 2.3\nName: client\nVersion: 1.0.0\nRequires-Dist: shared\n")},
	}
	high := []ociTestEntry{{name: "fixture", data: []byte("metadata")}}
	for i, s := range imageSlots {
		state := mask >> (2 * i) & 3
		if variant == "flat" {
			if state != 1 {
				version := [...]string{"1.0.0", "", "2.0.0", "2.0.0"}[state]
				low = append(low, ociTestEntry{name: s.filename(version), data: s.body(version)})
			}
			continue
		}
		a, b := s.filename("1.0.0"), s.filename("2.0.0")
		low = append(low, ociTestEntry{name: a, data: s.body("1.0.0")})
		if state == 1 || state == 2 && a != b {
			high = append(high, ociTestEntry{name: path.Join(path.Dir(a), ".wh."+path.Base(a))})
		}
		if state >= 2 {
			high = append(high, ociTestEntry{name: b, data: s.body("2.0.0")})
		}
		if state == 3 {
			high = append(high, ociTestEntry{name: path.Join(path.Dir(a), ".wh..wh..opq")})
		}
	}
	if variant == "flat" {
		return []ociTestLayer{{entries: low}}
	}
	if variant == "reversed-gzip" {
		slices.Reverse(low)
		slices.Reverse(high)
	}
	return []ociTestLayer{{entries: low}, {entries: high, gzip: variant == "reversed-gzip"}}
}

type imageLink struct{ from, to, condition string }
type imageInventory struct {
	paths map[string]string
	links map[imageLink]int
}

func expectedImageInventory(row string) imageInventory {
	paths := map[string]string{nodeClient: modelModules + "client/package.json", pythonClient: modelSite + "client-1.0.0.dist-info/METADATA"}
	links := map[imageLink]int{}
	for i, s := range imageSlots {
		if row[i] == '0' {
			continue
		}
		v := string(row[i]) + ".0.0"
		purl := fmt.Sprintf(s.purl, v)
		paths[purl] = s.filename(v)
		if s.client != "" {
			condition := ""
			if s.client == nodeClient {
				condition = ancestorCondition
			}
			links[imageLink{s.client, purl, condition}]++
		}
	}
	for purl := range paths {
		links[imageLink{"root", purl, ""}]++
	}
	return imageInventory{paths, links}
}

// Count edges rather than comparing sets so duplicates are visible too.
type imageProjection struct {
	refs  map[string]string
	paths map[string]string
	links map[imageLink]int
}

func (w imageInventory) projection(root string) *imageProjection {
	return &imageProjection{map[string]string{root: "root"}, maps.Clone(w.paths), maps.Clone(w.links)}
}

func (p *imageProjection) add(id, purl string) error {
	if id == "" || p.refs[id] != "" || p.paths[purl] == "" {
		return fmt.Errorf("unexpected or duplicate record %q (%q)", id, purl)
	}
	p.refs[id] = purl
	delete(p.paths, purl)
	return nil
}

func (p *imageProjection) edge(from, to, condition string) {
	p.links[imageLink{p.refs[from], p.refs[to], condition}]--
}

func (p *imageProjection) finish() error {
	if len(p.paths) > 0 {
		return fmt.Errorf("missing packages %v", p.paths)
	}
	for pair, n := range p.links {
		if n != 0 {
			return fmt.Errorf("edge %+v: expected minus observed = %d", pair, n)
		}
	}
	return nil
}

func (w imageInventory) native(doc model.Document) error {
	p := w.projection("root")
	for _, c := range doc.Components {
		if err := p.add(c.ID, c.PURL); err != nil {
			return err
		}
		if len(c.Evidence) == 0 || !strings.HasSuffix(c.Evidence[0].InputPath, "!/"+w.paths[c.PURL]) {
			return fmt.Errorf("incorrect evidence for %s, want %s", c.PURL, w.paths[c.PURL])
		}
	}
	for _, e := range doc.Edges {
		if (e.From == "root" && e.Kind != "installed") || (e.From != "root" && e.Kind != "depends_on") {
			return fmt.Errorf("unexpected edge kind %s from %s", e.Kind, e.From)
		}
		p.edge(e.From, e.To, e.Condition)
	}
	return p.finish()
}

func (w imageInventory) cycloneDX(a imageCDX) error {
	root := a.Metadata.Component.Ref
	if root == "" {
		return fmt.Errorf("missing root reference")
	}
	p := w.projection(root)
	for _, c := range a.Components {
		if err := p.add(c.Ref, c.PURL); err != nil {
			return err
		}
	}
	for _, c := range a.Components {
		for _, prop := range c.Properties {
			if prop.Name != "ravel:conditionalEdge" {
				continue
			}
			var e struct{ To, Kind, Condition string }
			if json.Unmarshal([]byte(prop.Value), &e) != nil || e.Kind != "depends_on" || e.Condition == "" {
				return fmt.Errorf("bad conditional edge %q", prop.Value)
			}
			p.edge(c.Ref, e.To, e.Condition)
		}
	}
	for _, e := range a.Dependencies {
		for _, d := range e.DependsOn {
			p.edge(e.Ref, d, "")
		}
	}
	return p.finish()
}

func (w imageInventory) spdx(b imageSPDX) error {
	if len(b.DocumentDescribes) != 1 || b.DocumentDescribes[0] == "" {
		return fmt.Errorf("expected one root")
	}
	root := b.DocumentDescribes[0]
	p := w.projection(root)
	roots := 0
	for _, pkg := range b.Packages {
		if pkg.SPDXID == root {
			roots++
			continue
		}
		var url string
		for _, r := range pkg.ExternalRefs {
			if r.ReferenceType == "purl" {
				if url != "" {
					return fmt.Errorf("multiple PURLs for %s", pkg.SPDXID)
				}
				url = r.ReferenceLocator
			}
		}
		if err := p.add(pkg.SPDXID, url); err != nil {
			return err
		}
	}
	if roots != 1 {
		return fmt.Errorf("SPDX expected one root package, got %d", roots)
	}
	for _, e := range b.Relationships {
		var condition string
		switch e.RelationshipType {
		case "DEPENDS_ON":
		case "OTHER":
			raw, ok := strings.CutPrefix(e.Comment, "ravel:conditionalEdge=")
			var link struct{ Kind, Condition string }
			if !ok || json.Unmarshal([]byte(raw), &link) != nil || link.Kind != "depends_on" || link.Condition == "" {
				return fmt.Errorf("bad conditional edge %q", e.Comment)
			}
			condition = link.Condition
		default:
			return fmt.Errorf("unexpected relationship %s", e.RelationshipType)
		}
		p.edge(e.SPDXElementID, e.RelatedSPDXElement, condition)
	}
	return p.finish()
}

func TestOCIModelLayers(t *testing.T) {
	t.Parallel()
	runImageModel(t, "layers", 4096, []string{"012", "012", "012", "012", "012", "012"}, []string{"layered", "reversed-gzip", "flat"}, func(layout string, index int, row, variant string) error {
		doc, err := modelImage(t, layout, renderImageLayers(index, variant)...)
		if err != nil {
			return err
		}
		want := expectedImageInventory(row)
		if err := want.native(doc); err != nil {
			return fmt.Errorf("native: %w", err)
		}
		a, b, err := modelExports(doc)
		if err != nil {
			return err
		}
		if err := want.cycloneDX(a); err != nil {
			return fmt.Errorf("CycloneDX: %w", err)
		}
		if err := want.spdx(b); err != nil {
			return fmt.Errorf("SPDX: %w", err)
		}
		return nil
	})
}
