package quality

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbommeta"
	"github.com/Pirikara/Ravel/internal/sbomschema"
)

const Profile = "ravel-baseline-1"
const MaxBytes = 64 << 20

type Finding struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

type Result struct {
	Profile     string    `json:"profile"`
	Format      string    `json:"format"`
	SchemaValid bool      `json:"schemaValid"`
	Passed      bool      `json:"passed"`
	Errors      int       `json:"errors"`
	Warnings    int       `json:"warnings"`
	Truncated   int       `json:"truncated"`
	Findings    []Finding `json:"findings"`
	Limitations []string  `json:"limitations"`
}

func (r *Result) add(level, code, path, message string) {
	if level == "error" {
		r.Errors++
	} else if level == "warning" {
		r.Warnings++
	}
	if len(r.Findings) < 2000 {
		r.Findings = append(r.Findings, Finding{level, code, path, message})
	} else {
		r.Truncated++
	}
}

type object = map[string]any

func obj(v any) object { o, _ := v.(map[string]any); return o }
func arr(v any) []any  { a, _ := v.([]any); return a }
func str(v any) string { s, _ := v.(string); return s }
func known(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && !strings.EqualFold(s, "NOASSERTION") && !strings.EqualFold(s, "UNKNOWN") && !strings.EqualFold(s, "NONE")
}

func modelContact(o object) model.Contact {
	return model.Contact{Name: str(o["name"]), Email: str(o["email"])}
}

func repositoryURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && u.Scheme != ""
}

func spdxRepository(c object) bool {
	// Ravel keeps development metadata separately from registry/download
	// locations. A registry sourceInfo description is not a source repository.
	comment := str(c["comment"])
	const marker = "Development repository metadata: "
	for {
		i := strings.Index(comment, marker)
		if i < 0 {
			break
		}
		comment = comment[i+len(marker):]
		var v object
		if json.NewDecoder(strings.NewReader(comment)).Decode(&v) == nil && repositoryURL(str(v["safeUrl"])) {
			return true
		}
	}
	for _, v := range arr(c["externalRefs"]) {
		ref := obj(v)
		if ref["referenceType"] == "vcs" && repositoryURL(str(ref["referenceLocator"])) {
			return true
		}
	}
	return strings.Contains(str(c["sourceInfo"]), "Source kind: vcs; location: ")
}

// Evaluate checks document structure and declared information. It neither
// verifies artifact bytes nor establishes the completeness of the inventory.
func Evaluate(data []byte, profile string) (Result, error) {
	r := Result{Profile: Profile, Findings: []Finding{}, Limitations: []string{"Checks document structure and declared metadata; does not prove inventory completeness, artifact authenticity, or correctness of every dependency.", "Supplier, manufacturer and author declarations are not independently authenticated.", "A recorded checksum is not verification of the corresponding artifact bytes."}}
	if profile != Profile {
		return r, fmt.Errorf("unsupported quality profile %q", profile)
	}
	if len(data) > MaxBytes {
		return r, fmt.Errorf("SBOM input exceeds 64 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	var document object
	if err := d.Decode(&document); err != nil {
		return r, err
	}
	var extra struct{}
	if d.Decode(&extra) != io.EOF {
		return r, fmt.Errorf("expected one JSON SBOM document")
	}
	switch {
	case document["bomFormat"] == "CycloneDX" && document["specVersion"] == "1.7":
		r.Format = "cyclonedx-json"
	case document["spdxVersion"] == "SPDX-2.3":
		r.Format = "spdx-json"
	case document["schemaVersion"] == "0.1":
		r.Format = "ravel-json"
	default:
		r.add("error", "unsupported_format", "/", "Expected Ravel 0.1, CycloneDX 1.7 or SPDX 2.3 JSON")
		return r, nil
	}
	if err := sbomschema.Validate(r.Format, document); err != nil {
		message := err.Error()
		if len(message) > 4096 {
			message = message[:4096] + "..."
		}
		r.add("error", "schema_invalid", "/", message)
		return r, nil
	}
	r.SchemaValid = true
	metadata := obj(document["metadata"])
	toolName, toolVersion, timestamp, organization := "", "", "", ""
	var phases, authors []any
	structuredSPDX := false
	packageIDs := map[string]bool{}
	var primaryRefs []primaryReference
	components := arr(document["components"])
	rootID := "root"
	switch r.Format {
	case "ravel-json":
		timestamp = str(metadata["timestamp"])
		toolName = str(obj(metadata["tool"])["name"])
		toolVersion = str(obj(metadata["tool"])["version"])
		phases = arr(metadata["lifecycles"])
		authors = arr(metadata["authors"])
		organization = str(metadata["organization"])
		if !known(str(document["project"])) {
			r.add("error", "primary_component_missing", "/project", "A nonempty scan/project identity is required")
		}
		coverage := obj(document["coverage"])
		if len(arr(coverage["issues"])) > 0 || coverage["graphState"] != "complete_for_scope" || coverage["originState"] != "complete_for_scope" {
			r.add("warning", "coverage_incomplete", "/coverage", "Inspect native coverage; profile success does not remove analysis limits")
		}
	case "cyclonedx-json":
		timestamp = str(metadata["timestamp"])
		authors = arr(metadata["authors"])
		organization = str(obj(metadata["manufacturer"])["name"])
		tools := arr(metadata["tools"])
		if o := obj(metadata["tools"]); o != nil {
			tools = arr(o["components"])
		}
		for _, t := range tools {
			if n := str(obj(t)["name"]); known(n) {
				toolName = n
				toolVersion = str(obj(t)["version"])
				if known(toolVersion) {
					break
				}
			}
		}
		for _, p := range arr(metadata["lifecycles"]) {
			value := str(obj(p)["phase"])
			if value == "" {
				value = str(obj(p)["name"])
			}
			phases = append(phases, value)
		}
		root := obj(metadata["component"])
		rootID = str(root["bom-ref"])
		if !known(str(root["name"])) || rootID == "" {
			r.add("error", "primary_component_missing", "/metadata/component", "A primary component name and bom-ref are required")
		}
	case "spdx-json":
		components = arr(document["packages"])
		for _, v := range components {
			packageIDs[str(obj(v)["SPDXID"])] = true
		}

		timestamp = str(obj(document["creationInfo"])["created"])
		for _, c := range arr(obj(document["creationInfo"])["creators"]) {
			s := str(c)
			if strings.HasPrefix(s, "Tool: ") {
				toolName = strings.TrimPrefix(s, "Tool: ")
			}
			if strings.HasPrefix(s, "Person: ") {
				authors = append(authors, s)
			}
			if strings.HasPrefix(s, "Organization: ") {
				organization = strings.TrimPrefix(s, "Organization: ")
			}
		}
		comment := str(document["comment"])
		if strings.HasPrefix(comment, "Ravel generation metadata: ") {
			var generation *spdxGeneration
			if json.Unmarshal([]byte(strings.TrimPrefix(comment, "Ravel generation metadata: ")), &generation) == nil && generation != nil {
				structuredSPDX = true
				toolName, toolVersion = generation.Tool.Name, generation.Tool.Version
				for _, phase := range generation.Lifecycles {
					phases = append(phases, phase)
				}
				r.spdxGenerationConsistency(generation, arr(obj(document["creationInfo"])["creators"]), timestamp)
			} else {
				r.add("error", "generation_metadata_invalid", "/comment", "Ravel generation annotation is not a metadata object")
			}
		}
		primaryRefs = spdxPrimaryReferences(document, packageIDs)
		rootID = ""
		if len(primaryRefs) > 0 {
			rootID = primaryRefs[0].id
		}
		if rootID == "" {
			r.add("error", "primary_component_missing", "/documentDescribes", "The document must identify a primary package")
		}
	}
	if _, err := time.Parse(time.RFC3339, timestamp); err != nil {
		r.add("error", "generation_timestamp_missing_or_invalid", "/metadata", "A valid document creation timestamp is required")
	}
	if !known(toolName) {
		r.add("error", "generator_missing", "/metadata", "A named generation tool is required")
	}
	if !known(toolVersion) {
		level := "error"
		if r.Format == "spdx-json" && !structuredSPDX && known(toolName) {
			level = "warning"
		}
		r.add(level, "generator_version_unknown", "/metadata", "A structured generation tool version is unavailable")
	} else if toolVersion == "dev" || toolVersion == "(devel)" {
		r.add("warning", "generator_unversioned", "/metadata", "Pin a release/build identity for reproducible generation")
	}
	if len(phases) == 0 {
		level := "error"
		if r.Format == "spdx-json" && !structuredSPDX {
			level = "warning"
		}
		r.add(level, "lifecycle_unknown", "/metadata", "The data capture lifecycle is not declared; SPDX 2.3 has no native lifecycle field")
	}
	validPhases := map[string]bool{"design": true, "pre-build": true, "build": true, "post-build": true, "operations": true, "discovery": true, "decommission": true}
	for _, p := range phases {
		if value := str(p); !known(value) {
			r.add("error", "lifecycle_invalid", "/metadata", "Lifecycle must be nonempty")
		} else if !validPhases[value] {
			r.add("warning", "lifecycle_custom_or_unknown", "/metadata", "Lifecycle is not a recognized standard phase: "+value)
		}
	}
	if len(authors) == 0 && !known(organization) {
		r.add("warning", "document_creator_unknown", "/metadata", "No responsible person or organization is declared; tool identity alone does not identify one")
	}
	if r.Format != "spdx-json" {
		for i, v := range authors {
			a := obj(v)
			if err := sbommeta.ValidateContact(modelContact(a)); err != nil {
				r.add("error", "document_author_invalid", fmt.Sprintf("/metadata/authors/%d", i), err.Error())
			}
		}
	}
	// Index repository declarations once; validation remains linear in inventory
	// and graph size even for images with many development metadata records.
	development := map[string]bool{}
	for _, v := range arr(document["development"]) {
		ref := obj(v)
		if repositoryURL(str(ref["safeUrl"])) {
			development[str(ref["occurrence"])] = true
		}
	}
	for _, v := range arr(document["origins"]) {
		ref := obj(v)
		if ref["kind"] == "vcs" && repositoryURL(str(ref["safeUrl"])) {
			development[str(ref["occurrence"])] = true
		}
	}
	if r.Format == "cyclonedx-json" {
		if primary := obj(metadata["component"]); primary != nil {
			r.componentAttributes(primary, "/metadata/component", rootID, development)
		}
	}
	paths := make([]string, len(components))
	for i := range components {
		paths[i] = fmt.Sprintf("/components/%d", i)
		if r.Format == "spdx-json" {
			paths[i] = fmt.Sprintf("/packages/%d", i)
		}
	}
	if r.Format == "cyclonedx-json" {
		// Containment is separate from dependency relationships. Include nested
		// components in the identity index without inventing dependency edges.
		for i, v := range arr(obj(metadata["component"])["components"]) {
			components = append(components, v)
			paths = append(paths, fmt.Sprintf("/metadata/component/components/%d", i))
		}
		for i := 0; i < len(components); i++ {
			for j, child := range arr(obj(components[i])["components"]) {
				components = append(components, child)
				paths = append(paths, fmt.Sprintf("%s/components/%d", paths[i], j))
			}
		}
	}

	ids := map[string]bool{}
	if r.Format == "ravel-json" {
		ids["root"] = true
	}
	if r.Format == "cyclonedx-json" && rootID != "" {
		ids[rootID] = true
	}
	if r.Format == "spdx-json" {
		ids[str(document["SPDXID"])] = true
	}
	for i, raw := range components {
		c := obj(raw)
		path := paths[i]
		id, name := str(c["id"]), str(c["name"])
		if r.Format == "cyclonedx-json" {
			id = str(c["bom-ref"])
		}
		if r.Format == "spdx-json" {
			id = str(c["SPDXID"])
		}
		if id == "" || ids[id] {
			r.add("error", "component_id_invalid", path, "Component IDs must be nonempty and unique")
		}
		ids[id] = true
		if !known(name) {
			r.add("error", "component_name_missing", path, "A nonempty component name is required")
		}
		r.componentAttributes(c, path, id, development)
	}
	if r.Format == "spdx-json" {
		for _, ref := range primaryRefs {
			if !packageIDs[ref.id] {
				r.add("error", "primary_component_dangling", ref.path, "Primary package does not exist")
			}
		}
	}
	if r.Format == "spdx-json" {
		for _, field := range []string{"files", "snippets"} {
			for i, v := range arr(document[field]) {
				id := str(obj(v)["SPDXID"])
				if ids[id] {
					r.add("error", "component_id_invalid", fmt.Sprintf("/%s/%d", field, i), "SPDX element IDs must be unique")
				}
				ids[id] = true
			}
		}
	}
	if r.Format == "cyclonedx-json" {
		services := append([]any(nil), arr(document["services"])...)
		for i := 0; i < len(services); i++ {
			s := obj(services[i])
			id := str(s["bom-ref"])
			if id != "" {
				if ids[id] {
					r.add("error", "component_id_invalid", "/services", "BOM references must be unique")
				}
				ids[id] = true
			}
			services = append(services, arr(s["services"])...)
		}
	}
	checkRef := func(ref, path string) {
		if r.Format == "cyclonedx-json" && strings.HasPrefix(ref, "urn:cdx:") {
			r.add("warning", "external_relationship_unverified", path, "BOM-Link relationships are outside local graph checks")
			return
		}
		if ref == "" || !ids[ref] {
			r.add("error", "relationship_dangling", path, "Relationship references an unknown local component")
		}
	}
	switch r.Format {
	case "ravel-json":
		for _, field := range []string{"origins", "development"} {
			for i, v := range arr(document[field]) {
				checkRef(str(obj(v)["occurrence"]), fmt.Sprintf("/%s/%d", field, i))
			}
		}
		for i, v := range arr(document["edges"]) {
			e := obj(v)
			p := fmt.Sprintf("/edges/%d", i)
			checkRef(str(e["from"]), p)
			checkRef(str(e["to"]), p)
		}
	case "cyclonedx-json":
		for i, v := range arr(document["dependencies"]) {
			e := obj(v)
			p := fmt.Sprintf("/dependencies/%d", i)
			checkRef(str(e["ref"]), p)
			for _, to := range arr(e["dependsOn"]) {
				checkRef(str(to), p)
			}
			for _, to := range arr(e["provides"]) {
				checkRef(str(to), p)
			}
		}
	case "spdx-json":
		for i, v := range arr(document["relationships"]) {
			e := obj(v)
			p := fmt.Sprintf("/relationships/%d", i)
			for _, field := range []string{"spdxElementId", "relatedSpdxElement"} {
				ref := str(e[field])
				if strings.HasPrefix(ref, "DocumentRef-") {
					r.add("warning", "external_relationship_unverified", p, "External document relationships are outside this profile's local graph checks")
				} else if ref != "NONE" && ref != "NOASSERTION" {
					checkRef(ref, p)
				}
			}
		}
	}
	if len(components) == 0 || r.Format == "spdx-json" && len(components) == 1 && str(obj(components[0])["SPDXID"]) == rootID {
		r.add("warning", "empty_inventory", "/components", "An empty inventory does not establish absence of dependencies")
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Level != b.Level {
			return a.Level < b.Level
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		return a.Path < b.Path
	})
	r.Passed = r.Errors == 0
	return r, nil
}
