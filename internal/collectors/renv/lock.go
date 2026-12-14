package renv

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/safeurl"
)

const maxLockBytes = 32 << 20

var packageName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.]{0,127}$`)
var remotePart = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var remoteSHA = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

type lockfile struct {
	R struct {
		Version      string `json:"Version"`
		Repositories []struct {
			Name string `json:"Name"`
			URL  string `json:"URL"`
		} `json:"Repositories"`
	} `json:"R"`
	Packages map[string]json.RawMessage `json:"Packages"`
}

type packageRecord struct {
	Package        string          `json:"Package"`
	Version        string          `json:"Version"`
	Source         string          `json:"Source"`
	Repository     string          `json:"Repository"`
	RemoteURL      string          `json:"RemoteUrl"`
	RemoteType     string          `json:"RemoteType"`
	RemoteHost     string          `json:"RemoteHost"`
	RemoteUsername string          `json:"RemoteUsername"`
	RemoteRepo     string          `json:"RemoteRepo"`
	RemoteSHA      string          `json:"RemoteSha"`
	Requirements   json.RawMessage `json:"Requirements"`
	Depends        json.RawMessage `json:"Depends"`
	Imports        json.RawMessage `json:"Imports"`
	LinkingTo      json.RawMessage `json:"LinkingTo"`
	License        json.RawMessage `json:"License"`
	URL            json.RawMessage `json:"URL"`
}

type packageEntry struct {
	id, name string
	record   packageRecord
	evidence model.Evidence
}

func CollectLock(filename, project string) (model.Document, error) {
	info, err := os.Stat(filename)
	if err != nil {
		return model.Document{}, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxLockBytes {
		return model.Document{}, errors.New("renv lockfile size is invalid or exceeds limit")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return model.Document{}, err
	}
	if len(data) > maxLockBytes {
		return model.Document{}, errors.New("renv lockfile exceeds size limit")
	}
	var lock lockfile
	if err := json.Unmarshal(data, &lock); err != nil {
		return model.Document{}, fmt.Errorf("invalid renv.lock JSON: %w", err)
	}
	if lock.Packages == nil {
		return model.Document{}, errors.New("renv.lock has no Packages map")
	}
	doc := common.NewDocument(filename, project, "renv", data)
	baseEvidence := common.Evidence(filename, "renv-lock", "", data)
	runtimeEvidence := baseEvidence
	runtimeEvidence.Pointer = "/R/Version"
	common.RecordRuntime(&doc, "r", lock.R.Version, "recorded", "", runtimeEvidence)
	repositories := map[string]string{}
	for _, repository := range lock.R.Repositories {
		if repository.Name != "" {
			repositories[repository.Name] = safeurl.Clean(repository.URL)
		}
	}
	names := make([]string, 0, len(lock.Packages))
	for name := range lock.Packages {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := map[string]packageEntry{}
	for _, name := range names {
		var record packageRecord
		if err := json.Unmarshal(lock.Packages[name], &record); err != nil || !packageName.MatchString(name) || record.Package != name || !validVersion(record.Version) {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "renv_package_invalid", Name: name})
			continue
		}
		id := "renv:" + common.ID(filename+"\x00"+name+"\x00"+record.Version)
		evidence := baseEvidence
		evidence.Pointer = "/Packages/" + name
		doc.Components = append(doc.Components, model.Component{ID: id, Kind: "package", Name: name, Version: record.Version, Evidence: []model.Evidence{evidence}})
		entries[name] = packageEntry{id: id, name: name, record: record, evidence: evidence}
		originStart := len(doc.Origins)
		addOrigin(&doc, entries[name], repositories)
		for _, origin := range doc.Origins[originStart:] {
			if origin.Kind == "declared_registry" {
				component := &doc.Components[len(doc.Components)-1]
				component.PURL = packageurl.NewPackageURL("cran", "", name, record.Version, nil, "").ToString()
				component.PURLBasis = "ecosystem_inferred"
			}
		}
		addMetadata(&doc, &doc.Components[len(doc.Components)-1], record, evidence)
		if len(entries) > 100000 {
			return model.Document{}, errors.New("renv.lock has too many package records")
		}
	}
	if len(entries) == 0 && len(names) > 0 {
		return model.Document{}, errors.New("renv.lock has no valid package records")
	}
	for _, name := range names {
		entry, ok := entries[name]
		if !ok {
			continue
		}
		addDependencies(&doc, entry, entries)
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues,
		model.Issue{Code: "missing_direct_dependencies"},
		model.Issue{Code: "renv_distribution_origin_unverified"},
		model.Issue{Code: "manifest_freshness_unverified"})
	common.Finalize(&doc)
	return doc, nil
}

func validVersion(version string) bool {
	return version != "" && len(version) <= 128 && strings.IndexFunc(version, unicode.IsControl) < 0
}

func addOrigin(doc *model.Document, entry packageEntry, repositories map[string]string) {
	record := entry.record
	evidence := entry.evidence
	if record.RemoteURL != "" {
		remoteType := record.RemoteType
		if remoteType == "" {
			remoteType = record.Source
		}
		if strings.EqualFold(remoteType, "local") {
			if len(record.RemoteURL) <= 4096 && strings.IndexFunc(record.RemoteURL, unicode.IsControl) < 0 && !strings.Contains(record.RemoteURL, "://") {
				doc.Origins = append(doc.Origins, model.Origin{Occurrence: entry.id, Kind: "local", LocalPath: record.RemoteURL, Status: "declared", Evidence: evidence})
			} else {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_source", Name: entry.name})
			}
			return
		}
		if clean := safeurl.Clean(record.RemoteURL); clean != "" {
			if strings.EqualFold(remoteType, "url") {
				doc.Origins = append(doc.Origins, model.Origin{Occurrence: entry.id, Kind: "download_url", SafeURL: clean, Status: "declared", Evidence: evidence})
				return
			}
			revision := ""
			if remoteSHA.MatchString(record.RemoteSHA) {
				revision = strings.ToLower(record.RemoteSHA)
			}
			vcs := ""
			switch strings.ToLower(remoteType) {
			case "git", "github", "gitlab", "bitbucket":
				vcs = "git"
			case "svn":
				vcs = "svn"
			}
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: entry.id, Kind: "vcs", VCSType: vcs, SafeURL: clean, Revision: revision, Status: "declared", Evidence: evidence})
			return
		}
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_source", Name: entry.name})
		return
	}
	if strings.EqualFold(record.Source, "GitHub") && remotePart.MatchString(record.RemoteUsername) && remotePart.MatchString(record.RemoteRepo) {
		if record.RemoteHost != "" && !strings.EqualFold(record.RemoteHost, "api.github.com") && !strings.EqualFold(record.RemoteHost, "github.com") {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "renv_source_unverified", Name: entry.name})
			return
		}
		url := "https://github.com/" + record.RemoteUsername + "/" + record.RemoteRepo
		revision := ""
		if remoteSHA.MatchString(record.RemoteSHA) {
			revision = strings.ToLower(record.RemoteSHA)
		}
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: entry.id, Kind: "vcs", VCSType: "git", SafeURL: url, Revision: revision, Status: "declared", Evidence: evidence})
		return
	}
	if strings.EqualFold(record.Source, "Repository") || strings.EqualFold(record.Source, "CRAN") || repositories[record.Source] != "" {
		url := repositories[record.Repository]
		if url == "" && (strings.HasPrefix(record.Repository, "https://") || strings.HasPrefix(record.Repository, "http://")) {
			url = safeurl.Clean(record.Repository)
		}
		if url == "" {
			url = repositories[record.Source]
		}
		if url != "" {
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: entry.id, Kind: "declared_registry", SafeURL: url, Status: "declared", Evidence: evidence})
		} else {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "renv_repository_unresolved", Name: entry.name})
		}
		return
	}
	if strings.HasPrefix(record.Source, "https://") || strings.HasPrefix(record.Source, "http://") {
		if clean := safeurl.Clean(record.Source); clean != "" {
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: entry.id, Kind: "download_url", SafeURL: clean, Status: "declared", Evidence: evidence})
		} else {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "unsafe_or_invalid_source", Name: entry.name})
		}
		return
	}
	if strings.HasPrefix(record.Source, "/") || strings.HasPrefix(record.Source, "./") || strings.HasPrefix(record.Source, "../") {
		doc.Origins = append(doc.Origins, model.Origin{Occurrence: entry.id, Kind: "local", LocalPath: record.Source, Status: "declared", Evidence: evidence})
		return
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "renv_source_unverified", Name: entry.name})
}
