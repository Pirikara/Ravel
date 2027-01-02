package export

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type reference struct {
	Type    string `json:"type"`
	URL     string `json:"url"`
	Comment string `json:"comment,omitempty"`
}

type cdxOccurrence struct {
	Location string `json:"location"`
}
type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

// A digest from a file used as metadata is not a physical occurrence of every
// component described in that file. Require the component's own location and hash.
func imageFileOccurrence(c model.Component) *cdxEvidence {
	for _, ev := range c.Evidence {
		layer, location, ok := strings.Cut(ev.InputPath, "!")
		if !ok || !strings.HasPrefix(layer, "oci:sha256:") || !strings.HasPrefix(location, "/") || !strings.HasPrefix(c.Context+";", "location="+location+";") {
			continue
		}
		for _, hash := range c.Hashes {
			if hash.Alg == "SHA-256" && hash.Content != "" && ev.InputDigest == "sha256:"+hash.Content {
				return &cdxEvidence{Occurrences: []cdxOccurrence{{Location: location}}}
			}
		}
	}
	return nil
}

type component struct {
	Evidence           *cdxEvidence    `json:"evidence,omitempty"`
	Type               string          `json:"type"`
	BomRef             string          `json:"bom-ref"`
	Name               string          `json:"name"`
	Version            string          `json:"version,omitempty"`
	PURL               string          `json:"purl,omitempty"`
	Hashes             []model.Hash    `json:"hashes,omitempty"`
	Properties         []property      `json:"properties,omitempty"`
	ExternalReferences []reference     `json:"externalReferences,omitempty"`
	Licenses           []licenseChoice `json:"licenses,omitempty"`
	Supplier           *organization   `json:"supplier,omitempty"`
	Manufacturer       *organization   `json:"manufacturer,omitempty"`
	Components         []component     `json:"components,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type bom struct {
	Compositions []composition `json:"compositions,omitempty"`
	BomFormat    string        `json:"bomFormat"`
	SpecVersion  string        `json:"specVersion"`
	Version      int           `json:"version"`
	Metadata     any           `json:"metadata"`
	Components   []component   `json:"components"`
	Dependencies []dependency  `json:"dependencies,omitempty"`
}

func CycloneDX(doc model.Document) ([]byte, error) {
	root := component{Type: "application", BomRef: "root", Name: doc.Project}
	if doc.Root != nil && doc.Root.Name != "" {
		root.Name = doc.Root.Name
		root.Version = doc.Root.Version
		applyCycloneDXLicenses(&root, doc.Root.Licenses)
		applyCycloneDXEntities(&root, doc.Root.Supplier, doc.Root.Manufacturer)
	}
	for _, group := range []struct {
		kind  string
		items []model.VersionRequirement
	}{{"runtime", doc.Runtimes}, {"tool", doc.Tools}} {
		for _, runtime := range group.items {
			value, err := json.Marshal(runtime)
			if err != nil {
				return nil, err
			}
			root.Properties = append(root.Properties, property{Name: "ravel:" + group.kind + "Requirement", Value: string(value)})
		}
	}
	for _, provenance := range doc.Git {
		value, err := json.Marshal(provenance)
		if err != nil {
			return nil, err
		}
		root.Properties = append(root.Properties, property{Name: "ravel:gitProvenance", Value: string(value)})
	}
	rootDevelopment := []model.Development{}
	for _, source := range doc.Development {
		if source.Occurrence == "root" {
			rootDevelopment = append(rootDevelopment, source)
		}
	}
	applyCycloneDXDevelopment(&root, rootDevelopment, nil)
	out := bom{
		BomFormat: "CycloneDX", SpecVersion: "1.7", Version: 1,
		Components: []component{},
	}
	lockAnnotations := imageLockAnnotations(doc)
	origins := map[string][]model.Origin{}
	for _, o := range doc.Origins {
		origins[o.Occurrence] = append(origins[o.Occurrence], o)
	}
	development := map[string][]model.Development{}
	for _, source := range doc.Development {
		development[source.Occurrence] = append(development[source.Occurrence], source)
	}
	for _, c := range doc.Components {
		kind := "library"
		if c.Kind == "module" || c.Kind == "file" {
			kind = "file"
		} else if c.Kind == "application" {
			kind = "application"
		} else if c.Kind == "container" {
			kind = "container"
		}
		item := component{Type: kind, BomRef: c.ID, Name: c.Name, Version: c.Version, PURL: c.PURL, Hashes: c.Hashes, Evidence: imageFileOccurrence(c)}
		if c.Kubernetes != nil {
			data, _ := json.Marshal(c.Kubernetes)
			item.Properties = append(item.Properties, property{Name: "ravel:kubernetes", Value: string(data)})
		}
		if c.Image != nil {
			data, _ := json.Marshal(c.Image)
			item.Properties = append(item.Properties, property{Name: "ravel:image", Value: string(data)})
		}
		applyCycloneDXEntities(&item, c.Supplier, c.Manufacturer)
		applyCycloneDXLicenses(&item, c.Licenses)
		if method := javaIdentityMethod(c); method != "" {
			item.Properties = append(item.Properties, property{Name: "ravel:identityMethod", Value: method})
		}
		if c.PURLBasis != "" {
			item.Properties = append(item.Properties, property{Name: "ravel:purlBasis", Value: c.PURLBasis})
		}
		if len(c.Patches) > 0 {
			// The lockfile integrity is for the unmodified tarball, not the
			// package tree after the project patch has been applied.
			item.Hashes = nil
			for _, hash := range c.Hashes {
				item.Properties = append(item.Properties, property{Name: "ravel:baseArtifactHash", Value: hash.Alg + ":" + hash.Content})
			}
			for _, patch := range c.Patches {
				item.Properties = append(item.Properties, property{Name: "ravel:patchStatus", Value: patch.Status})
				if patch.Path != "" {
					item.Properties = append(item.Properties, property{Name: "ravel:patchPath", Value: patch.Path})
				}
				if patch.Hash != nil {
					item.Properties = append(item.Properties, property{Name: "ravel:patchHash", Value: patch.Hash.Alg + ":" + patch.Hash.Content})
				}
			}
		}
		seenVCS := map[string]bool{}
		if c.Platform != "" {
			item.Properties = append(item.Properties, property{Name: "ravel:platform", Value: c.Platform})
		}
		if c.Context != "" {
			item.Properties = append(item.Properties, property{Name: "ravel:context", Value: c.Context})
		}
		for _, o := range origins[c.ID] {
			if ref, ok := originReference(o, c); ok {
				item.ExternalReferences = append(item.ExternalReferences, ref)
			}
			switch o.Kind {
			case "declared_registry":
				item.Properties = append(item.Properties, property{Name: "ravel:declaredRegistry", Value: o.SafeURL})
			case "vcs":
				seenVCS[o.SafeURL] = true
				if o.Revision != "" {
					item.Properties = append(item.Properties, property{Name: "ravel:vcsRevision", Value: o.Revision})
				}
			case "local":
				if o.LocalPath != "" {
					item.Properties = append(item.Properties, property{Name: "ravel:localPath", Value: o.LocalPath})
				}
			case "download_url":
			case "registry_identity":
				value := o.SafeURL
				if value == "" {
					value = o.Target
				}
				item.Properties = append(item.Properties, property{Name: "ravel:registryIdentity", Value: value})
			case "podspec":
				item.Properties = append(item.Properties, property{Name: "ravel:podspec", Value: o.SafeURL})
			case "module_replacement":
				item.Properties = append(item.Properties, property{Name: "ravel:moduleReplacement", Value: o.Target})
			case "sdk":
				item.Properties = append(item.Properties, property{Name: "ravel:sdk", Value: o.Target})
			}
		}
		applyCycloneDXDevelopment(&item, development[c.ID], seenVCS)
		item.Properties = append(item.Properties, lockAnnotations[c.ID]...)
		item.Properties = append(item.Properties, archiveAnnotations(c)...)
		out.Components = append(out.Components, item)
	}
	conditional, err := annotateConditionalEdges(doc, &root, &out)
	if err != nil {
		return nil, err
	}
	edges := map[string][]string{}
	for _, e := range doc.Edges {
		if e.Condition != "" || e.Kind == "observed" || e.Kind == "contains" {
			continue
		}
		edges[e.From] = append(edges[e.From], e.To)
	}
	refs := []string{"root"}
	for _, c := range doc.Components {
		refs = append(refs, c.ID)
	}
	for _, ref := range refs {
		children := edges[ref]
		if len(children) == 0 && (conditional[ref] || doc.Coverage.GraphState != "complete_for_scope") {
			continue
		}
		sort.Strings(children)
		// Native edges retain declaration roles and evidence. CycloneDX's
		// dependsOn is a set of targets, so multiple roles share one entry.
		children = slices.Compact(children)
		if children == nil {
			children = []string{}
		}
		out.Dependencies = append(out.Dependencies, dependency{Ref: ref, DependsOn: children})
	}
	out.Compositions = dependencyCompositions(refs, conditional, doc.Coverage.GraphState)
	root, out.Components, err = nestContainedComponents(root, out.Components, doc.Edges)
	if err != nil {
		return nil, err
	}
	out.Metadata, err = cycloneDXMetadata(doc, root)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(out, "", "  ")
}

// A composition applies only to dependency relationships for the listed refs.
func dependencyCompositions(refs []string, conditional map[string]bool, graphState string) []composition {
	slices.Sort(refs)
	refs = slices.DeleteFunc(slices.Compact(refs), func(ref string) bool { return ref == "" })
	if graphState == "partial" {
		// Native coverage gives no precise owner for every gap in a partial graph.
		// The aggregate of the listed dependency relationships is incomplete.
		return []composition{{Aggregate: "incomplete", Dependencies: refs}}
	}

	var ordinary, conditioned []string
	for _, ref := range refs {
		if conditional[ref] {
			conditioned = append(conditioned, ref)
		} else {
			ordinary = append(ordinary, ref)
		}
	}
	var results []composition
	if len(conditioned) > 0 {
		results = append(results, composition{Aggregate: "incomplete", Dependencies: conditioned})
	}
	if len(ordinary) > 0 {
		aggregate := "unknown"
		if graphState == "complete_for_scope" {
			aggregate = "complete"
		}
		results = append(results, composition{Aggregate: aggregate, Dependencies: ordinary})
	}
	return results
}

func archiveAnnotations(c model.Component) []property {
	var annotations []property
	for _, ref := range c.ArchiveReferences {
		value, _ := json.Marshal(ref)
		annotations = append(annotations, property{Name: "ravel:archiveReference", Value: string(value)})
	}
	return annotations
}

func javaIdentityMethod(c model.Component) string {
	for _, ev := range c.Evidence {
		switch ev.Method {
		case model.JavaPOMMatch, model.JavaManifestMatch:
			return ev.Method
		}
	}
	return ""
}
