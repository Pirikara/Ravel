package oci

import (
	"bytes"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/licensing"
	"github.com/Pirikara/Ravel/internal/model"
)

var (
	pearName    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,127}$`)
	pearVersion = regexp.MustCompile(`^[0-9][A-Za-z0-9.+_-]{0,127}$`)
	pearChannel = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*(/[A-Za-z0-9-]+)*$`)
)

func isPEARRegistry(name string) bool {
	if !strings.HasSuffix(name, ".reg") {
		return false
	}
	dir := path.Dir(name)
	if strings.HasPrefix(path.Base(dir), ".channel.") {
		dir = path.Dir(dir)
	}
	return path.Base(dir) == ".registry"
}

func collectPEARRegistration(doc *model.Document, file string, state imageSystemFile) {
	if state.status != "" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "pear_registry_" + state.status, Name: file})
		return
	}
	fields, ok := pearFields(file, state.data)
	if !ok {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "pear_registry_invalid", Name: file})
		return
	}
	name, channel, version := fields["name"], fields["channel"], fields["version.release"]
	ev := common.Evidence("oci:"+state.layer+"!/"+file, "pear-registry", "/version/release", state.data)
	ev.Method = "installed-metadata"
	id := "pear:" + common.ID(file+"\x00"+channel+"\x00"+name+"\x00"+version)
	c := model.Component{
		ID: id, Kind: "package", Name: name, Version: version, Context: "location=/" + file,
		PURL:      packageurl.NewPackageURL("generic", "pear/"+channel, name, version, nil, "").ToString(),
		PURLBasis: "ecosystem_inferred", Evidence: []model.Evidence{ev},
	}
	licenseEv := ev
	licenseEv.Pointer = "/license"
	license := fields["license"]
	if value, ok := fields["license._content"]; ok {
		license, licenseEv.Pointer = value, "/license/_content"
	}
	if len(license) <= 1024 && utf8.ValidString(license) && !strings.ContainsRune(license, 0) {
		c.Licenses = licensing.Declare(license, "license", licenseEv)
	}
	if _, declared := fields["license"]; declared && len(c.Licenses) == 0 {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "license_declaration_unresolved", Name: name})
	}
	doc.Components = append(doc.Components, c)
	doc.Edges = append(doc.Edges, model.Edge{From: "root", To: id, Kind: "installed", Evidence: ev})
	// The registry names a channel, not a transport protocol or download URL.
	ev.Pointer = "/channel"
	doc.Origins = append(doc.Origins, model.Origin{Occurrence: id, Kind: "registry_identity", Target: channel, Status: "recorded_in_install_metadata", Evidence: ev})
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "pear_registry_graph_unavailable", Name: file}, model.Issue{Code: "distribution_source_unavailable", Name: name})
}

// PEAR stores PHP-serialized arrays. Read only scalar and array data, using
// byte lengths even for strings containing quotes or serialization delimiters.
// Never instantiate objects, follow references or evaluate PHP.
type pearReader []byte

func (r *pearReader) take(prefix string) bool {
	if !bytes.HasPrefix(*r, []byte(prefix)) {
		return false
	}
	*r = (*r)[len(prefix):]
	return true
}

func (r *pearReader) length() (int, bool) {
	i := bytes.IndexByte(*r, ':')
	if i < 1 || i > 7 || (*r)[0] < '0' || (*r)[0] > '9' {
		return 0, false
	}
	n, err := strconv.Atoi(string((*r)[:i]))
	if err != nil || n > len(*r)-i-1 {
		return 0, false
	}
	*r = (*r)[i+1:]
	return n, true
}

func (r *pearReader) text() ([]byte, bool) {
	n, ok := r.length()
	if !ok || !r.take(`"`) || len(*r) < n {
		return nil, false
	}
	b := (*r)[:n]
	*r = (*r)[n:]
	return b, r.take(`";`)
}

func (r *pearReader) number(kind byte) bool {
	i := bytes.IndexByte(*r, ';')
	if i < 1 || i > 32 {
		return false
	}
	raw := string((*r)[:i])
	*r = (*r)[i+1:]
	switch kind {
	case 'b':
		return raw == "0" || raw == "1"
	case 'i':
		_, err := strconv.ParseInt(raw, 10, 64)
		return err == nil
	default:
		_, err := strconv.ParseFloat(raw, 64)
		return err == nil
	}
}

func pearKey(scope string, raw []byte) string {
	switch scope {
	case "root":
		switch string(raw) {
		case "name", "channel", "version", "license":
			return string(raw)
		}
	case "version":
		if string(raw) == "release" {
			return "version.release"
		}
	case "license":
		if string(raw) == "_content" {
			return "license._content"
		}
	}
	return ""
}

// Only the root, version and license arrays have fields of interest.
// All other entries, including dependency and compatibility records, must
// still be structurally complete but cannot supply an installed identity.
func (r *pearReader) array(depth int, scope string, fields map[string]string) bool {
	if depth > 32 || !r.take("a:") {
		return false
	}
	count, ok := r.length()
	if !ok || !r.take("{") {
		return false
	}
	for range count {
		key := ""
		if r.take("s:") {
			raw, ok := r.text()
			if !ok {
				return false
			}
			key = pearKey(scope, raw)
		} else if !r.take("i:") || !r.number('i') {
			return false
		}
		if key != "" {
			if _, duplicate := fields[key]; duplicate {
				return false
			}
			fields[key] = ""
		}
		if len(*r) < 2 {
			return false
		}
		kind := (*r)[0]
		switch {
		case kind == 'a':
			if !r.array(depth+1, key, fields) {
				return false
			}
		case r.take("s:"):
			b, ok := r.text()
			if !ok {
				return false
			}
			if key != "" {
				fields[key] = string(b)
			}
		case r.take("N;"):
		case r.take("i:") || r.take("d:") || r.take("b:"):
			if !r.number(kind) {
				return false
			}
		default:
			return false
		}
	}
	return r.take("}")
}

func pearFields(file string, data []byte) (map[string]string, bool) {
	r := pearReader(data)
	fields := map[string]string{}
	if !r.array(0, "root", fields) || len(r) != 0 {
		return nil, false
	}
	name, version, channel := fields["name"], fields["version.release"], fields["channel"]
	if !pearName.MatchString(name) || !pearVersion.MatchString(version) || len(channel) > 255 || !pearChannel.MatchString(channel) ||
		path.Base(file) != strings.ToLower(name)+".reg" {
		return nil, false
	}
	channel = strings.ToLower(channel)
	dir := path.Dir(file)
	if channel != "pear.php.net" {
		if path.Base(dir) != ".channel."+strings.ReplaceAll(channel, "/", "_") {
			return nil, false
		}
		dir = path.Dir(dir)
	}
	fields["channel"] = channel
	return fields, path.Base(dir) == ".registry"
}
