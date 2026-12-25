package javaarchive

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

var (
	javaToken   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,255}$`)
	javaGroup   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_][A-Za-z0-9_-]*)*$`)
	kotlinBuild = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)-release-[0-9]+$`)
)

// Apply the same precedence to standalone, image and embedded archives.
// A partial identity can supply a name and version without a Maven PURL.
func populate(doc *model.Document, component *model.Component, archive *zip.Reader, name, prefix string, coord *coordinate, ambiguous bool, budget *metadataBudget) {
	if coord == nil && !ambiguous {
		candidate, source, method := localIdentity(archive, name, budget)
		if candidate != nil {
			proof := component.Evidence[0]
			proof.Pointer = "/" + prefix + source
			proof.Method = method
			component.Evidence = append(component.Evidence, proof)
			if candidate.group != "" {
				coord = candidate
			} else {
				component.Name, component.Version = candidate.artifact, candidate.version
			}
		}
	}
	if component.Kind == "file" && (coord != nil || component.Version != "") {
		component.Kind = "package"
	}
	if coord == nil {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "artifact_identity_unresolved", Name: name})
		return
	}
	component.Name, component.Version = coord.group+":"+coord.artifact, coord.version
	setCoordinatePURL(component, coord)
	ev := component.Evidence[0]
	addPOMMetadata(doc, archive, *coord, component, ev.InputPath, strings.TrimPrefix(ev.InputDigest, "sha256:"), prefix)
}

const manifestPath = "META-INF/MANIFEST.MF"

func localIdentity(archive *zip.Reader, name string, budget *metadataBudget) (*coordinate, string, string) {
	filename := path.Base(name)
	var manifest, pom *zip.File
	var kotlin, groovy bool
	var nativeGroup, nativeArtifact string
	for _, f := range archive.File {
		switch {
		case strings.EqualFold(f.Name, manifestPath):
			if manifest != nil {
				return nil, "", ""
			}
			manifest = f
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			// Never bypass an invalid or conflicting Maven descriptor.
			return nil, "", ""
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.xml"):
			if pom != nil {
				return nil, "", ""
			}
			pom = f
		case strings.HasPrefix(f.Name, "META-INF/native-image/") && path.Base(f.Name) == "native-image.properties":
			if parts := strings.Split(f.Name, "/"); len(parts) == 5 {
				if nativeGroup != "" {
					return nil, "", ""
				}
				nativeGroup, nativeArtifact = parts[2], parts[3]
			}
		case strings.HasPrefix(f.Name, "META-INF/") && strings.HasSuffix(f.Name, ".kotlin_module"):
			kotlin = true
		case f.Name == "META-INF/groovy-release-info.properties":
			groovy = true
		}
	}
	if pom != nil {
		return pomIdentity(pom, filename), pom.Name, model.JavaPOMMatch
	}
	if manifest == nil || manifest.UncompressedSize64 > maxDescriptor || manifest.UncompressedSize64 > uint64(*budget) {
		return nil, "", ""
	}
	*budget -= metadataBudget(manifest.UncompressedSize64)
	raw, err := readEntry(manifest, maxDescriptor)
	if err != nil {
		return nil, "", ""
	}
	fields := mainHeaders(raw)
	if c := layoutIdentity(name, fields); c != nil {
		return c, manifest.Name, model.JavaManifestMatch
	}
	title := fields["implementation-title"]
	version := fields["implementation-version"]
	vendor := fields["implementation-vendor-id"]
	bundle, _, _ := strings.Cut(fields["bundle-symbolicname"], ";")
	if version == "" {
		version = fields["bundle-version"]
	}
	isKotlin := kotlin && fields["implementation-vendor"] == "JetBrains" && strings.HasPrefix(title, "kotlin-")
	if build := kotlinBuild.FindStringSubmatch(version); isKotlin && build != nil {
		version = build[1]
	}
	artifact, ok := strings.CutSuffix(strings.TrimSuffix(filename, path.Ext(filename)), "-"+version)
	// Some distributions prefix the release filename with its exact group.
	// Confirm both fields before stripping anything: artifact IDs can contain dots.
	if strings.Contains(vendor, ".") && javaGroup.MatchString(vendor) && artifact == vendor+"."+title {
		artifact = title
	}
	if !ok || !javaToken.MatchString(version) || !javaToken.MatchString(artifact) {
		return nil, "", ""
	}
	// A versioned filename alone cannot establish a group. In particular an
	// OSGi symbolic name or JPMS module may differ from the Maven namespace.
	group := ""
	module := fields["automatic-module-name"]
	titlePrefix := strings.HasPrefix(strings.ToLower(title), strings.ToLower(artifact)+" ")
	switch {
	case nativeArtifact == artifact && title == artifact:
		group = nativeGroup
	case isKotlin && strings.ReplaceAll(title, ".", "-") == artifact:
		group = "org.jetbrains.kotlin"
	case groovy && strings.HasPrefix(version, "3.") && bundle == artifact && (artifact == "groovy" || strings.HasPrefix(artifact, "groovy-")) && module == "org.codehaus."+strings.ReplaceAll(artifact, "-", "."):
		group = "org.codehaus.groovy"
	case titlePrefix && module != "" && module == bundle && matchesDomain(module, fields["implementation-url"]):
		group = module
	case strings.EqualFold(title, artifact):
		group = vendor
	case vendor != "" && strings.HasSuffix(vendor, "."+artifact) && strings.HasPrefix(bundle, vendor+".") && titlePrefix:
		group = vendor
	case bundle == artifact || strings.HasSuffix(bundle, "."+artifact) || strings.HasPrefix(artifact, bundle+"-") && bundle != "":
		// The bundle identifies the library, but supplies no reliable group.
	default:
		return nil, "", ""
	}
	if len(group) > 256 || !javaGroup.MatchString(group) || (!strings.Contains(group, ".") && group != artifact) || (vendor != "" && vendor != group) {
		group = ""
	}
	return &coordinate{group, artifact, version}, manifest.Name, model.JavaManifestMatch
}

// A project URL can corroborate an existing namespace without being a
// download URL or a registry. Never issue a request to it.
func matchesDomain(group, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return false
	}
	parts := strings.Split(u.Hostname(), ".")
	slices.Reverse(parts)
	return len(parts) >= 2 && strings.Join(parts, ".") == group
}

// Require independent evidence for the exact boundary of the group path.
// Never infer it by consuming arbitrary directories above an embedded JAR.
func layoutIdentity(name string, fields map[string]string) *coordinate {
	artifact := fields["project-name"]
	if !javaToken.MatchString(artifact) {
		return nil
	}
	main := fields["main-class"]
	dot := strings.LastIndexByte(main, '.')
	if dot <= 0 || dot > 256 || !javaGroup.MatchString(main[:dot]) || !javaToken.MatchString(main[dot+1:]) {
		return nil
	}
	group := main[:dot]
	version := path.Base(path.Dir(name))
	if !javaToken.MatchString(version) || (fields["implementation-version"] != "" && fields["implementation-version"] != version) {
		return nil
	}
	suffix := "/" + strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + version + "/" + artifact + "-" + version + ".jar"
	if !strings.HasSuffix("/"+name, suffix) {
		return nil
	}
	return &coordinate{group, artifact, version}
}

// The main section ends at the first empty line. Attributes after that
// describe individual entries and must not identify the entire archive.
func mainHeaders(raw []byte) map[string]string {
	headers := map[string]string{}
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))
	main, _, _ := bytes.Cut(raw, []byte("\n\n"))
	main = bytes.ReplaceAll(main, []byte("\n "), nil)
	for line := range strings.SplitSeq(string(main), "\n") {
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			return nil
		}
		key := strings.ToLower(k)
		switch key {
		case "implementation-title", "implementation-version", "implementation-vendor", "implementation-vendor-id", "bundle-symbolicname", "bundle-version", "automatic-module-name", "implementation-url", "project-name", "main-class":
			if _, duplicate := headers[key]; duplicate {
				return nil
			}
			headers[key] = v
		}
	}
	return headers
}

// Accept only literal coordinates corroborated by the Maven directory and
// release filename. An unrelated embedded POM may describe shaded code.
func pomIdentity(entry *zip.File, filename string) *coordinate {
	parts := strings.Split(entry.Name, "/")
	if len(parts) != 5 || entry.UncompressedSize64 > maxDescriptor {
		return nil
	}
	raw, err := readEntry(entry, maxDescriptor)
	if err != nil {
		return nil
	}
	var p struct {
		XMLName       xml.Name `xml:"project"`
		Group         string   `xml:"groupId"`
		Artifact      string   `xml:"artifactId"`
		Version       string   `xml:"version"`
		ParentGroup   string   `xml:"parent>groupId"`
		ParentVersion string   `xml:"parent>version"`
	}
	if xml.Unmarshal(raw, &p) != nil {
		return nil
	}
	if p.Group == "" {
		p.Group = p.ParentGroup
	}
	if p.Version == "" {
		p.Version = p.ParentVersion
	}
	if p.Group != parts[2] || p.Artifact != parts[3] || len(p.Group) > 256 || !javaGroup.MatchString(p.Group) || !javaToken.MatchString(p.Artifact) || !javaToken.MatchString(p.Version) {
		return nil
	}
	release := p.Artifact + "-" + p.Version + path.Ext(filename)
	if filename != release && filename != p.Group+"."+release {
		return nil
	}
	return &coordinate{p.Group, p.Artifact, p.Version}
}
