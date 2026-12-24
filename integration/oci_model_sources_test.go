package integration_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

// Two installations per family. The generator uses successive base-three
// digits, while the oracle looks up each occurrence in reverse record order.
func renderImageSources(mask int, row string) ([]ociTestEntry, map[string]string) {
	suffixes := [...]string{"tgz", "zip", "whl"}
	entries := []ociTestEntry{}
	wants := map[string]string{}
	n := mask
	for r, root := range []string{"alpha/", "beta/"} {
		for i, file := range []string{"node_modules/shared/package.json", "vendor/composer/installed.json", "lib/python3.12/site-packages/shared-1.0.0.dist-info/METADATA"} {
			path := root + file
			v := n % 3
			n /= 3
			url := ""
			if v > 0 {
				url = fmt.Sprintf("https://repo%d.example.invalid/shared.%s", v, suffixes[i])
			}
			expected := row[3*r+i]
			wants[path] = ""
			if expected != '0' {
				wants[path] = "https://repo" + string(expected) + ".example.invalid/shared." + suffixes[i]
			}
			var data string
			switch i {
			case 0:
				data = `{"name":"shared","version":"1.0.0"`
				if url != "" {
					data += `,"_resolved":"` + url + `"`
				}
				data += "}"
			case 1:
				data = `[{"name":"demo/shared","version":"1.0.0"`
				if url != "" {
					data += `,"dist":{"type":"zip","url":"` + url + `"}`
				}
				data += "}]"
			case 2:
				data = "Metadata-Version: 2.3\nName: shared\nVersion: 1.0.0\n"
				if url != "" {
					entries = append(entries, ociTestEntry{name: strings.TrimSuffix(path, "METADATA") + "direct_url.json", data: []byte(`{"url":"` + url + `","archive_info":{}}`)})
				}
			}
			entries = append(entries, ociTestEntry{name: path, data: []byte(data)})
		}
	}

	return entries, wants
}

func imageOrigins(doc model.Document, wants map[string]string) (map[string]string, error) {
	remaining := maps.Clone(wants)
	urls := map[string]string{}
	for _, o := range doc.Origins {
		if o.SafeURL == "" || o.Kind != "download_url" || o.Status != "recorded_in_install_metadata" || urls[o.Occurrence] != "" {
			return nil, fmt.Errorf("invalid or duplicate origin for %q", o.Occurrence)
		}
		urls[o.Occurrence] = o.SafeURL
	}
	seen := map[string]bool{}
	expected := map[string]string{}
	for _, c := range doc.Components {
		if c.ID == "" || seen[c.ID] || len(c.Evidence) == 0 {
			return nil, fmt.Errorf("missing evidence or invalid occurrence ID %q", c.ID)
		}
		seen[c.ID] = true
		_, key, ok := strings.Cut(c.Evidence[0].InputPath, "!/")
		url, found := remaining[key]
		if !ok || !found || urls[c.ID] != url {
			return nil, fmt.Errorf("origin for %q: got %q, want %q (known path %t)", key, urls[c.ID], url, found)
		}
		if url != "" {
			expected[c.ID] = url
		}
		delete(remaining, key)
		delete(urls, c.ID)
	}
	if len(urls)+len(remaining) > 0 {
		return nil, fmt.Errorf("unmatched URLs %v, missing paths %v", urls, remaining)
	}
	return expected, nil
}

func checkImageOrigins(cdx imageCDX, spdx imageSPDX, expected map[string]string) error {
	consume := func(remaining map[string]string, owner, value string) error {
		var src struct{ Occurrence, SafeURL, Status, Kind string }
		if json.Unmarshal([]byte(value), &src) != nil || src.Occurrence != owner || src.Kind != "download_url" || src.Status != "recorded_in_install_metadata" || src.SafeURL == "" || src.SafeURL != remaining[owner] {
			return fmt.Errorf("incorrect origin on %q: got %q, want %q", owner, src.SafeURL, remaining[owner])
		}
		delete(remaining, owner)
		return nil
	}
	remaining := maps.Clone(expected)
	for _, c := range cdx.Components {
		for _, prop := range c.Properties {
			if prop.Name == "ravel:installedOrigin" {
				if err := consume(remaining, c.Ref, prop.Value); err != nil {
					return fmt.Errorf("CycloneDX: %w", err)
				}
			}
		}
	}
	if len(remaining) > 0 {
		return fmt.Errorf("CycloneDX missing origins %v", remaining)
	}
	remaining = maps.Clone(expected)
	for _, pkg := range spdx.Packages {
		// These fixture URLs and paths contain no semicolon delimiters.
		var id string
		for field := range strings.SplitSeq(pkg.Comment, "; ") {
			if v, ok := strings.CutPrefix(field, "ravel:occurrence="); ok {
				if id != "" || pkg.SPDXID != imageSPDXID(v) {
					return fmt.Errorf("SPDX occurrence %q on wrong or duplicate package %q", v, pkg.SPDXID)
				}
				id = v
			}
		}
		for field := range strings.SplitSeq(pkg.Comment, "; ") {
			if v, ok := strings.CutPrefix(field, "ravel:installedOrigin="); ok {
				if err := consume(remaining, id, v); err != nil {
					return fmt.Errorf("SPDX: %w", err)
				}
			}
		}
	}
	if len(remaining) > 0 {
		return fmt.Errorf("SPDX missing origins %v", remaining)
	}
	return nil
}

func TestOCIModelSources(t *testing.T) {
	runImageModel(t, "sources", 729, []string{"012", "012", "012", "012", "012", "012"}, []string{"origins"}, func(layout string, index int, row, _ string) error {
		entries, paths := renderImageSources(index, row)
		doc, err := modelImage(t, layout, ociTestLayer{entries: entries})
		if err != nil {
			return err
		}
		expected, err := imageOrigins(doc, paths)
		if err != nil {
			return err
		}
		a, b, err := modelExports(doc)
		if err != nil {
			return err
		}
		return checkImageOrigins(a, b, expected)
	})
}
