package vuln

import (
	"fmt"
	"slices"
	"strings"

	"deps.dev/util/semver"
	"github.com/Pirikara/Ravel/internal/model"
	packageurl "github.com/package-url/packageurl-go"
)

const (
	affected    = "affected"
	unaffected  = "unaffected"
	unknown     = "needs_review"
	conflicting = "conflicting"
)

func system(eco string) semver.System {
	if eco == "pypi" {
		return semver.PyPI
	}
	return semver.NPM
}
func parsed(sys semver.System, v string) (*semver.Version, bool) {
	x, e := sys.Parse(v)
	return x, e == nil && !x.IsWildcard() && v != ""
}
func repoMatch(k coordinate, version, expr string) string {
	sys := system(k.Ecosystem)
	v, ok := parsed(sys, version)
	if !ok || strings.TrimSpace(expr) == "" {
		return unknown
	}
	if k.Ecosystem == "npm" {
		for _, part := range strings.Split(expr, ",") {
			if strings.TrimSpace(part) == "" {
				return unknown
			}
		}
		expr = strings.ReplaceAll(expr, ",", " ")
	} else if _, ok := parsed(sys, strings.TrimSpace(expr)); ok {
		// Repository advisories can name a single affected release without an operator.
		expr = "==" + strings.TrimSpace(expr)
	}
	c, e := sys.ParseConstraint(expr)
	if e != nil {
		return unknown
	}
	if c.MatchVersion(v) {
		return affected
	}
	return unaffected
}

func knownStatus(s string) string {
	if s == affected || s == unaffected {
		return s
	}
	return unknown
}

func intervalMatch(k coordinate, version string, r interval) (status string, applies bool) {
	if r.Less != "" && r.Through != "" || r.Version == "" || version == "" {
		return unknown, true
	}
	if r.Less == "" && r.Through == "" && len(r.Changes) == 0 && (r.Type == "" || r.Type == "custom") {
		if version == r.Version {
			return knownStatus(r.Status), true
		}
		// Only a versionType with known equivalence can rule out different spellings.
		sys := system(k.Ecosystem)
		v, ok := parsed(sys, version)
		bound, valid := parsed(sys, r.Version)
		if !ok || !valid {
			return unknown, true
		}
		if v.Compare(bound) == 0 {
			return knownStatus(r.Status), true
		}
		return "", false
	}
	sys := system(k.Ecosystem)
	if !(k.Ecosystem == "npm" && r.Type == "semver" || k.Ecosystem == "pypi" && (r.Type == "pep440" || r.Type == "python" || r.Type == "pep-440")) {
		return unknown, true
	}
	v, ok := parsed(sys, version)
	low, valid := parsed(sys, r.Version)
	if !ok || !valid {
		return unknown, true
	}
	if v.Compare(low) < 0 {
		return "", false
	}
	upper := r.Less
	if upper == "" {
		upper = r.Through
	}
	if upper == "" && v.Compare(low) != 0 {
		return "", false
	}
	if upper != "" && upper != "*" {
		hi, ok := parsed(sys, upper)
		if !ok || hi.Compare(low) < 0 {
			return unknown, true
		}
		if c := v.Compare(hi); c > 0 || c == 0 && r.Less != "" {
			return "", false
		}
	}
	st := knownStatus(r.Status)
	var last *semver.Version
	for _, ch := range r.Changes {
		at, ok := parsed(sys, ch.At)
		if !ok || at.Compare(low) < 0 || last != nil && at.Compare(last) <= 0 {
			return unknown, true
		}
		if v.Compare(at) >= 0 {
			st = knownStatus(ch.Status)
		}
		last = at
	}
	return st, true
}

func cveMatch(c occurrence, a cveClaim) string {
	p := a.Product
	if a.Conditional || len(p.Platforms)+len(p.Modules)+len(p.Files)+len(p.Routines) > 0 {
		return unknown
	}
	if p.PURL != "" {
		q, e := packageurl.FromString(p.PURL)
		if e != nil || len(q.Qualifiers) > 0 || q.Subpath != "" {
			return unknown
		}
		if q.Version != "" && q.Version != c.Version {
			return unknown
		}
	}
	if _, ok := parsed(system(c.Key.Ecosystem), c.Version); !ok {
		return unknown
	}
	state := ""
	for _, r := range p.Versions {
		st, ok := intervalMatch(c.Key, c.Version, r)
		if !ok {
			continue
		}
		if state != "" && st != state {
			return unknown
		}
		state = st
	}
	if state != "" {
		return state
	}
	return knownStatus(p.Default)
}

type Evidence struct {
	Source     string      `json:"source"`
	ID         string      `json:"id"`
	Publisher  string      `json:"publisher"`
	URL        string      `json:"url"`
	Status     string      `json:"status"`
	Severity   string      `json:"severity,omitempty"`
	Range      string      `json:"range,omitempty"`
	Fixed      string      `json:"fixed,omitempty"`
	Updated    string      `json:"updated,omitempty"`
	Digest     string      `json:"recordDigest,omitempty"`
	Conditions *cveProduct `json:"cveAffected,omitempty"`
}

type Finding struct {
	Upstreams     []model.Development `json:"upstreams,omitempty"`
	Deployments   []Deployment        `json:"deployments,omitempty"`
	Component     string              `json:"componentId"`
	Ecosystem     string              `json:"ecosystem"`
	Name          string              `json:"name"`
	Version       string              `json:"version"`
	ID            string              `json:"id"`
	Status        string              `json:"status"`
	Severity      string              `json:"severity"`
	IdentityBasis string              `json:"identityBasis"`
	Locations     []string            `json:"locations,omitempty"`
	Evidence      []Evidence          `json:"evidence"`
}
type Issue struct {
	Component string `json:"componentId,omitempty"`
	Source    string `json:"source"`
	Reason    string `json:"reason"`
}
type Report struct {
	Sources          []string          `json:"sources"`
	CVERecords       int               `json:"cveRecords,omitempty"`
	CVEIndexedClaims int               `json:"cveIndexedClaims,omitempty"`
	ThresholdMet     bool              `json:"thresholdMet"`
	InventoryDigest  string            `json:"inventoryDigest"`
	SnapshotDigest   string            `json:"snapshotDigest"`
	CVERevision      string            `json:"cveRevision,omitempty"`
	Repositories     map[string]string `json:"repositoryCheckedAt,omitempty"`
	Packages         int               `json:"occurrences"`
	Findings         []Finding         `json:"findings"`
	Issues           []Issue           `json:"issues"`
	Partial          bool              `json:"partial"`
}

func severityRank(s string) int {
	return slices.Index([]string{"unknown", "low", "medium", "high", "critical"}, s)
}
func ValidSeverity(s string) bool { return severityRank(s) > 0 }
func (r Report) Fails(level string) bool {
	if level == "" {
		return false
	}
	for _, f := range r.Findings {
		if f.Status == affected && severityRank(f.Severity) >= severityRank(level) {
			return true
		}
	}
	return false
}

func match(c occurrence, s Snapshot, cves []cveClaim) ([]Finding, []Issue) {
	var issues []Issue
	groups := map[string][]Evidence{}
	if c.IdentityIssue != "" {
		issues = append(issues, Issue{c.ID, "identity", c.IdentityIssue})
	}
	if _, ok := parsed(system(c.Key.Ecosystem), c.Version); !ok {
		issues = append(issues, Issue{c.ID, "identity", "unresolved package version"})
	}
	if s.RepositoryEnabled && len(c.Repositories) == 0 {
		issues = append(issues, Issue{c.ID, "repository", "no GitHub upstream identified"})
	}
	for repo, explicit := range c.Repositories {
		if !s.RepositoryEnabled {
			break
		}
		rec := s.Repositories[repo]
		for _, a := range rec.Advisories {
			if a.Withdrawn != "" {
				continue
			}
			if len(a.Packages) == 0 {
				issues = append(issues, Issue{c.ID, repo, a.ID + " has no affected package entries"})
				continue
			}
			for _, p := range a.Packages {
				if p.Package.Name == "" || p.Package.Ecosystem == "" {
					issues = append(issues, Issue{c.ID, repo, a.ID + " has an incomplete package identity"})
					continue
				}
				if normalized(p.Package.Ecosystem, p.Package.Name) != c.Key {
					continue
				}
				status := repoMatch(c.Key, c.Version, p.Range)
				if a.CachedOnly || status == affected && (c.IdentityIssue != "" || !explicit || len(c.Repositories) > 1) {
					status = unknown
				}
				ev := Evidence{Source: "github-repository", ID: a.ID, Publisher: repo, URL: "https://github.com/" + repo + "/security/advisories/" + a.ID, Status: status, Severity: a.Severity, Range: p.Range, Fixed: p.Fixed, Updated: a.Updated, Digest: a.Digest}
				key := a.ID
				if cveID.MatchString(a.CVE) {
					key = a.CVE
				}
				groups[key] = append(groups[key], ev)
			}
		}
	}
	for _, a := range cves {
		status := cveMatch(c, a)
		if s.CVE.CachedOnly || status == affected && c.IdentityIssue != "" {
			status = unknown
		}
		groups[a.ID] = append(groups[a.ID], Evidence{Source: "cvelistV5", ID: a.ID, Publisher: a.Provider, URL: "https://www.cve.org/CVERecord?id=" + a.ID, Status: status, Severity: a.Severity, Updated: a.Updated, Digest: a.Digest, Conditions: &a.Product})
	}
	var found []Finding
	for id, ev := range groups {
		slices.SortStableFunc(ev, func(a, b Evidence) int {
			return strings.Compare(a.Source+a.Publisher+a.ID+a.Range, b.Source+b.Publisher+b.ID+b.Range)
		})
		// Disjoint vulnerable ranges within an advisory are alternatives.
		byRecord := map[string]string{}
		sev := "unknown"
		for _, e := range ev {
			key := e.Source + "/" + e.Publisher + "/" + e.ID
			prev := byRecord[key]
			if prev == "" || e.Status == affected || e.Status == unknown && prev != affected {
				byRecord[key] = e.Status
			}
			if e.Status == affected && severityRank(e.Severity) > severityRank(sev) {
				sev = e.Severity
			}
		}
		states := map[string]bool{}
		for _, st := range byRecord {
			states[st] = true
		}
		st := unknown
		switch {
		case states[affected] && states[unaffected]:
			st = conflicting
		case states[affected]:
			st = affected
		case !states[unknown]:
			continue
		}
		reason := c.IdentityIssue
		if reason == "" {
			reason = c.PURLBasis
		}
		if reason == "" {
			reason = "package_coordinate"
		}
		f := Finding{Component: c.ID, Ecosystem: c.Key.Ecosystem, Name: c.Key.Name, Version: c.Version, ID: id, Status: st, Severity: sev, IdentityBasis: reason, Evidence: ev}
		for _, e := range c.Evidence {
			if e.InputPath != "" {
				f.Locations = append(f.Locations, e.InputPath)
			}
		}
		slices.Sort(f.Locations)
		f.Locations = slices.Compact(f.Locations)
		found = append(found, f)
		if st != affected {
			issues = append(issues, Issue{c.ID, id, fmt.Sprintf("advisory assessment: %s", st)})
		}
	}
	return found, issues
}
