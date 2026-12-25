package common

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

const MaxPythonDirectURLBytes = 64 << 10

var pythonVCSCommit = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
var pythonSVNRevision = regexp.MustCompile(`^[0-9]{1,20}$`)

// PythonDirectURL interprets PEP 610 installation metadata without reading a
// filesystem or claiming the recorded endpoint was actually used.
func PythonDirectURL(data []byte, occurrence string, evidence model.Evidence) (model.Origin, string) {
	var record struct {
		URL string `json:"url"`
		VCS *struct {
			VCS    string `json:"vcs"`
			Commit string `json:"commit_id"`
		} `json:"vcs_info"`
		Archive      map[string]json.RawMessage `json:"archive_info"`
		Directory    map[string]json.RawMessage `json:"dir_info"`
		Subdirectory string                     `json:"subdirectory"`
	}
	invalid := func(code string) (model.Origin, string) { return model.Origin{}, code }
	if len(data) > MaxPythonDirectURLBytes || json.Unmarshal(data, &record) != nil {
		return invalid("python_direct_url_invalid")
	}
	variants := 0
	for _, present := range []bool{record.VCS != nil, record.Archive != nil, record.Directory != nil} {
		if present {
			variants++
		}
	}
	if variants != 1 || record.URL == "" {
		return invalid("python_direct_url_invalid")
	}
	origin := model.Origin{Occurrence: occurrence, Status: "recorded_in_install_metadata", Evidence: evidence}
	if record.Directory != nil || (record.Archive != nil && strings.HasPrefix(strings.ToLower(record.URL), "file:")) {
		u, err := url.Parse(record.URL)
		if err != nil || u.Scheme != "file" || !strings.HasPrefix(u.Path, "/") || u.User != nil || (u.Host != "" && !strings.EqualFold(u.Host, "localhost")) {
			return invalid("python_direct_url_invalid")
		}
		origin.Kind = "local" // The original build-machine path is not a current package location.
	} else {
		origin.SafeURL = safeurl.Clean(record.URL)
		if origin.SafeURL == "" {
			return invalid("python_direct_url_unsupported")
		}
		origin.Kind = "download_url"
		if record.VCS != nil {
			vcs, commit := record.VCS.VCS, record.VCS.Commit
			if (vcs == "git" || vcs == "hg") && pythonVCSCommit.MatchString(commit) || vcs == "svn" && pythonSVNRevision.MatchString(commit) {
				origin.Kind, origin.Revision, origin.VCSType = "vcs", commit, vcs
			} else {
				return invalid("python_direct_url_unsupported")
			}
		}
	}
	if record.Subdirectory != "" {
		if path.IsAbs(record.Subdirectory) || path.Clean(record.Subdirectory) != record.Subdirectory || record.Subdirectory == ".." || strings.HasPrefix(record.Subdirectory, "../") || strings.ContainsAny(record.Subdirectory, "\\\x00\r\n") {
			return invalid("python_direct_url_invalid")
		}
		origin.Target = "subdirectory=" + record.Subdirectory
	}
	return origin, ""
}
