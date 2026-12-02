package python

import (
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

var requirementRevision = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)

// Direct requirements encode a Git ref in the URI path, rather than in the
// distribution version. Split before cleaning so userinfo and fragments cannot
// be confused with that ref. Keep percent-encoded '@' inside repository paths.
func directRequirementOrigin(raw string) (model.Origin, bool) {
	origin := model.Origin{Kind: "download_url", Status: "declared"}
	if strings.HasPrefix(raw, "git+") {
		origin.Kind, origin.VCSType = "vcs", "git"
		raw = strings.TrimPrefix(raw, "git+")
		parsed, err := url.Parse(raw)
		if err != nil {
			return model.Origin{}, false
		}
		escaped := parsed.EscapedPath()
		if at := strings.LastIndexByte(escaped, '@'); at >= 0 {
			revision, err := url.PathUnescape(escaped[at+1:])
			if err != nil || !requirementRevision.MatchString(revision) || strings.Contains(revision, "..") {
				return model.Origin{}, false
			}
			origin.Revision = revision
			parsed.RawPath = escaped[:at]
			parsed.Path, err = url.PathUnescape(parsed.RawPath)
			if err != nil {
				return model.Origin{}, false
			}
		}
		fragment, err := url.ParseQuery(parsed.Fragment)
		if err != nil {
			return model.Origin{}, false
		}
		if values, exists := fragment["subdirectory"]; exists {
			if len(values) != 1 || values[0] == "" || path.IsAbs(values[0]) || path.Clean(values[0]) != values[0] || values[0] == ".." || strings.HasPrefix(values[0], "../") || strings.ContainsAny(values[0], "\\\x00\r\n") {
				return model.Origin{}, false
			}
			origin.Target = "subdirectory=" + values[0]
		}
		raw = parsed.String()
	} else if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") {
		return model.Origin{}, false
	}
	origin.SafeURL = safeurl.Clean(raw)
	return origin, origin.SafeURL != ""
}

// A semicolon belongs to a direct URL unless whitespace precedes it. Ordinary
// version requirements use ';' directly as their environment-marker delimiter.
func requirementMarker(text string, direct bool) (string, string) {
	for i := 0; i < len(text); i++ {
		if text[i] == ';' && (!direct || i > 0 && (text[i-1] == ' ' || text[i-1] == '\t')) {
			return strings.TrimSpace(text[:i]), strings.TrimSpace(text[i+1:])
		}
	}
	return strings.TrimSpace(text), ""
}
