package integration_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

// Count complete records by their enclosing component. Comparing sets of
// coordinates or looking for strings anywhere in the file misses owner swaps.
type imageFact struct{ owner, field, value string }
type imageFacts map[imageFact]int

func (f imageFacts) add(owner, field, value string) {
	f[imageFact{owner, field, value}]++
}

func (f imageFacts) record(owner, field string, value any) {
	// Compare all fields, including pointers, layer paths and digests, while
	// allowing different JSON object member order and string escaping.
	b, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		panic(err)
	}
	canonical, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	f.add(owner, field, string(canonical))
}

func imageExportID(format, id string) string {
	if format == "cyclonedx-json" {
		return id
	}
	if id == "root" {
		return "SPDXRef-Root"
	}
	return imageSPDXID(id)
}

// Use native origin records, never SPDX comments, to determine a package's
// download location. These fixtures use normalized URLs and pinned VCS origins.
func imageDownloadLocation(origins []model.Origin) string {
	files, checkouts := map[string]bool{}, map[string]bool{}
	for _, o := range origins {
		if o.SafeURL == "" {
			continue
		}
		switch o.Kind {
		case "download_url":
			files[o.SafeURL] = true
		case "vcs":
			if o.Revision == "" {
				continue
			}
			vcs := o.VCSType
			if vcs == "" {
				vcs = "git"
			}
			value := vcs + "+" + o.SafeURL + "@" + o.Revision
			if path, ok := strings.CutPrefix(o.Target, "subdirectory="); ok && path != "" {
				parts := strings.Split(path, "/")
				for i := range parts {
					parts[i] = url.PathEscape(parts[i])
				}
				value += "#" + strings.Join(parts, "/")
			}
			checkouts[value] = true
		}
	}
	if len(files) == 0 {
		files = checkouts
	}
	if len(files) == 1 {
		for location := range files {
			return location
		}
	}
	return "NOASSERTION"
}

func expectedImageFacts(doc model.Document, format string) imageFacts {
	f := imageFacts{}
	owners := map[string]bool{}
	sources := map[string][]model.Origin{}
	if format == "spdx-json" {
		for _, o := range doc.Origins {
			sources[o.Occurrence] = append(sources[o.Occurrence], o)
		}
	}
	attach := func(id, field string, value any) {
		owners[id] = true
		f.record(imageExportID(format, id), field, value)
	}
	for _, c := range doc.Components {
		key := imageExportID(format, c.ID)
		f.add(key, "name", c.Name)
		f.add(key, "version", c.Version)
		if format == "spdx-json" {
			f.add(key, "downloadLocation", imageDownloadLocation(sources[c.ID]))
		}
		if c.Context != "" {
			f.add(key, "context", c.Context)
		}
		if c.PURLBasis != "" {
			f.add(key, "purlBasis", c.PURLBasis)
		}
		if c.Platform != "" && format == "cyclonedx-json" {
			f.add(key, "platform", c.Platform)
		}
		if c.Image != nil {
			f.record(key, "image", c.Image)
		}
		if c.Kubernetes != nil {
			f.record(key, "kubernetes", c.Kubernetes)
		}
		for _, h := range c.Hashes {
			f.add(key, "hash", strings.ReplaceAll(h.Alg, "-", "")+":"+h.Content)
		}
		for _, e := range c.Evidence {
			if e.Method == "image-lockfile-correlation" {
				attach(c.ID, "lockfileEvidence", e)
			}
		}
	}
	for _, d := range doc.Development {
		f.record(imageExportID(format, d.Occurrence), "developmentRepositoryEvidence", d)
		if format == "cyclonedx-json" {
			f.add(d.Occurrence, "developmentRepository", d.SafeURL)
		}
	}
	for _, o := range doc.Origins {
		if (o.Kind == "download_url" || o.Kind == "declared_registry") && o.SafeURL != "" {
			f.add(imageExportID(format, o.Occurrence), "source", o.Kind+" "+o.Status+" "+o.SafeURL)
		}
		switch o.Status {
		case "correlated_from_lockfile":
			attach(o.Occurrence, "lockfileOrigin", o)
		case "recorded_in_install_metadata":
			attach(o.Occurrence, "installedOrigin", o)
		}
	}
	for _, e := range doc.Edges {
		if e.Evidence.Method == "image-lockfile-correlation" {
			attach(e.From, "lockfileDependency", e)
		}
	}
	for id := range owners {
		f.add(imageExportID(format, id), "occurrence", id)
	}
	return f
}

// Read the standard distribution/source fields independently of the
// structured Ravel annotations. A URL by itself does not establish provenance.
func (f imageFacts) source(owner string, location *string, description string) {
	fields := map[string]string{}
	for _, part := range strings.Split(description, "; ") {
		if key, value, ok := strings.Cut(part, ": "); ok {
			fields[key] = value
		}
	}
	kind := fields["Source kind"]
	if kind != "download_url" && kind != "declared_registry" || fields["location"] == "" {
		return
	}
	if location != nil && fields["location"] != *location {
		f.add(owner, "conflicting location", *location)
	}
	f.add(owner, "source", kind+" "+fields["status"]+" "+fields["location"])
}

type cdxImageItem struct {
	ExternalReferences []struct{ Type, URL, Comment string }
	Evidence           struct{ Occurrences []struct{ Location string } }
	Ref                string `json:"bom-ref"`
	Name, Version      string
	Hashes             []model.Hash
	Properties         []struct{ Name, Value string }
	Components         []cdxImageItem
}

func readCDXImageFacts(data []byte) (imageFacts, error) {
	var bom struct {
		Metadata   struct{ Component cdxImageItem }
		Components []cdxImageItem
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, err
	}
	f := imageFacts{}
	queue := append(bom.Components, bom.Metadata.Component)
	for len(queue) > 0 {
		c := queue[0]
		queue = append(queue[1:], c.Components...)
		if c.Ref != "root" {
			f.add(c.Ref, "name", c.Name)
			f.add(c.Ref, "version", c.Version)
		}
		for _, h := range c.Hashes {
			f.add(c.Ref, "hash", strings.ReplaceAll(h.Alg, "-", "")+":"+h.Content)
		}
		for _, ref := range c.ExternalReferences {
			if ref.Type == "distribution" {
				f.source(c.Ref, &ref.URL, ref.Comment)
			}
		}
		for _, p := range c.Properties {
			name, ok := strings.CutPrefix(p.Name, "ravel:")
			if !ok {
				continue
			}
			switch name {
			case "context", "platform", "purlBasis", "occurrence", "developmentRepository":
				f.add(c.Ref, name, p.Value)
			case "lockfileOrigin", "installedOrigin", "lockfileDependency", "lockfileEvidence", "image", "kubernetes", "developmentRepositoryEvidence":
				var value map[string]any
				dec := json.NewDecoder(strings.NewReader(p.Value))
				dec.UseNumber()
				if !json.Valid([]byte(p.Value)) {
					return nil, fmt.Errorf("invalid %s on %s", name, c.Ref)
				}
				if err := dec.Decode(&value); err != nil {
					return nil, err
				}
				f.record(c.Ref, name, value)
			}
		}
	}
	return f, nil
}

func readSPDXImageFacts(data []byte) (imageFacts, error) {
	var bom struct {
		Packages []struct {
			SPDXID, Name, VersionInfo, Comment, SourceInfo, DownloadLocation string
			Checksums                                                        []struct{ Algorithm, ChecksumValue string }
		}
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, err
	}
	f := imageFacts{}
	for _, p := range bom.Packages {
		if p.SPDXID != "SPDXRef-Root" {
			f.add(p.SPDXID, "name", p.Name)
			f.add(p.SPDXID, "version", p.VersionInfo)
			f.add(p.SPDXID, "downloadLocation", p.DownloadLocation)
		}
		for _, line := range strings.Split(p.SourceInfo, "\n") {
			f.source(p.SPDXID, nil, line)
		}
		for _, h := range p.Checksums {
			f.add(p.SPDXID, "hash", h.Algorithm+":"+h.ChecksumValue)
		}
		if err := f.spdxComment(p.SPDXID, p.Comment); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// JSON annotations may themselves contain semicolons and escaped quotes.
// Decode one object at a time instead of splitting inside evidence records.
func (f imageFacts) spdxComment(owner, text string) error {
	for text != "" {
		var field string
		switch {
		case strings.HasPrefix(text, "Ravel image identity: "):
			field, text = "image", strings.TrimPrefix(text, "Ravel image identity: ")
		case strings.HasPrefix(text, "Ravel Kubernetes declaration: "):
			field, text = "kubernetes", strings.TrimPrefix(text, "Ravel Kubernetes declaration: ")
		case strings.HasPrefix(text, "Development repository metadata: "):
			field, text = "developmentRepositoryEvidence", strings.TrimPrefix(text, "Development repository metadata: ")
		case strings.HasPrefix(text, "ravel:"):
			var ok bool
			field, text, ok = strings.Cut(strings.TrimPrefix(text, "ravel:"), "=")
			if !ok {
				return fmt.Errorf("missing annotation value on %s", owner)
			}
			if field == "occurrence" {
				id, rest, _ := strings.Cut(text, "; ")
				f.add(owner, field, id)
				text = rest
				continue
			}
		default:
			item, rest, _ := strings.Cut(text, "; ")
			text = rest
			if context, ok := strings.CutPrefix(item, "Ravel context: "); ok {
				f.add(owner, "context", context)
			}
			if basis, ok := strings.CutPrefix(item, "Ravel PURL basis: "); ok {
				f.add(owner, "purlBasis", strings.TrimSuffix(basis, " (registry origin unverified)"))
			}
			continue
		}
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return err
		}
		switch field {
		case "lockfileOrigin", "installedOrigin", "lockfileDependency", "lockfileEvidence", "image", "kubernetes", "developmentRepositoryEvidence":
			f.record(owner, field, obj)
		}
		text = text[dec.InputOffset():]
		if text != "" && !strings.HasPrefix(text, "; ") {
			return fmt.Errorf("invalid annotation delimiter on %s", owner)
		}
		text = strings.TrimPrefix(text, "; ")
	}
	return nil
}

func compareImageFacts(doc model.Document, format string, data []byte) error {
	read := readCDXImageFacts
	if format == "spdx-json" {
		read = readSPDXImageFacts
	}
	got, err := read(data)
	if err != nil {
		return err
	}
	want := expectedImageFacts(doc, format)
	for record, n := range want {
		if got[record] != n {
			return fmt.Errorf("%s %s on %s: got %d copies, want %d of %s", format, record.field, record.owner, got[record], n, record.value)
		}
		delete(got, record)
	}
	for record := range got {
		return fmt.Errorf("%s unexpected %s on %s", format, record.field, record.owner)
	}
	return nil
}

// Exercise the CLI's actual writers and coverage reports on the same local
// layout. The native scan is checked against the fixture by the calling test.
func checkImageExports(t *testing.T, layout string, doc model.Document) map[string][]byte {
	t.Helper()
	outputs := map[string][]byte{}
	dir := t.TempDir()
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		out, report := filepath.Join(dir, format), filepath.Join(dir, format+".report")
		qualityCLI(t, 0, "scan", layout, "--format", format, "--output", out, "--report", report, "--no-cache")
		data := qualityRead(t, out)
		outputs[format] = data
		if err := compareImageFacts(doc, format, data); err != nil {
			t.Fatal(err)
		}
		if format == "spdx-json" {
			checkSPDXLinks(t, data, doc, -1)
		} else {
			checkCycloneDXLinks(t, data, doc)
		}
		if err := checkImageLosses(doc, format, qualityRead(t, report)); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("OCI export pair verified")
	return outputs
}

// Count input records that lack a complete representation in these fixtures.
// Only ordinary package metadata, unpatched SHA-256 artifacts and image
// correlation annotations are in scope.
func checkImageLosses(doc model.Document, format string, raw []byte) error {
	var report struct {
		OutputFormat string
		OutputLosses []struct {
			Code  string
			Count int
		}
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return err
	}
	got, want := map[string]int{}, map[string]int{}
	for _, r := range report.OutputLosses {
		if r.Count <= 0 || got[r.Code] != 0 {
			return fmt.Errorf("invalid loss entry: %+v", r)
		}
		got[r.Code] = r.Count
	}
	for _, c := range doc.Components {
		if format == "spdx-json" && c.Platform != "" {
			want["component_platforms_omitted"]++
		}
		for _, ev := range c.Evidence {
			if ev.Method != "image-lockfile-correlation" {
				want["evidence_records_omitted"]++
			}
		}
	}
	for _, e := range doc.Edges {
		if e.Condition != "" {
			want["conditional_edges_annotated"]++
		} else if e.Kind != "contains" {
			want["edge_kinds_omitted"]++
		}
		if e.Evidence.Collector != "" && e.Evidence.Method != "image-lockfile-correlation" {
			want["evidence_records_omitted"]++
		}
	}
	for _, o := range doc.Origins {
		if format == "spdx-json" {
			want["origin_records_as_text"]++
		}
		if o.Evidence.Collector != "" && o.Status != "recorded_in_install_metadata" && o.Status != "correlated_from_lockfile" {
			want["evidence_records_omitted"]++
		}
	}
	want["source_paths_omitted"] = 1 + len(doc.Sources)
	if n := len(doc.Coverage.Issues); n > 0 {
		want["coverage_issues_omitted"] = n
	}
	if format != report.OutputFormat || !maps.Equal(got, want) {
		return fmt.Errorf("%s loss report %v, want %v", format, got, want)
	}
	return nil
}
