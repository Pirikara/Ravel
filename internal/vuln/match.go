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

func parsed(sys semver.System, v string) (*semver.Version, bool) {
	if sys == opaqueVersion {
		return nil, false
	}
	if sys == semver.Go {
		v = "v" + strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
	}
	x, e := sys.Parse(v)
	return x, e == nil && !x.IsWildcard() && v != ""
}
func repoMatch(k coordinate, version, expr string) string {
	if !legacyEcosystem(k) {
		return publisherRange(k, version, strings.TrimSpace(expr))
	}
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

// GitHub publishers commonly express ranges as comma-separated comparisons
// even for ecosystems whose manifests use different interval syntax.
func publisherRange(k coordinate, version, expr string) string {
	if expr == "" {
		return unknown
	}
	if (k.Ecosystem == "maven" || k.Ecosystem == "nuget") && strings.ContainsAny(expr[:1], "[(") {
		sys := system(k.Ecosystem)
		c, err := sys.ParseConstraint(expr)
		v, ok := parsed(sys, version)
		if err != nil || !ok {
			return unknown
		}
		if c.MatchVersion(v) {
			return affected
		}
		return unaffected
	}
	inside := true
	for _, part := range strings.Split(expr, ",") {
		bound := strings.TrimSpace(part)
		op := "="
		for _, prefix := range []string{">=", "<=", "==", ">", "<", "="} {
			if strings.HasPrefix(bound, prefix) {
				op = prefix
				bound = strings.TrimSpace(bound[len(prefix):])
				break
			}
		}
		if !plainRelease.MatchString(strings.TrimPrefix(bound, "v")) {
			return unknown
		}
		cmp, ok := compareRelease(k, version, bound)
		if !ok {
			return unknown
		}
		switch op {
		case "=", "==":
			inside = inside && cmp == 0
		case ">":
			inside = inside && cmp > 0
		case ">=":
			inside = inside && cmp >= 0
		case "<":
			inside = inside && cmp < 0
		case "<=":
			inside = inside && cmp <= 0
		}
	}
	if inside {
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

// A named fix identifies one release. An internally inconsistent range can
// leave the releases before another listed fix unresolved.
func repositoryAssessment(k coordinate, version, expr, fixed string) (status string, uncertainGap, listedFix bool) {
	status = repoMatch(k, version, expr)
	if fixed == "" {
		return status, false, false
	}

	laterFix, overlap := false, false
	for _, item := range strings.Split(fixed, ",") {
		item = strings.TrimSpace(item)
		cmp, ok := compareRelease(k, version, item)
		if !ok {
			continue
		}
		switch cmp {
		case 0:
			// Some orderings ignore build metadata when comparing precedence.
			_, installedBuild, hasInstalledBuild := strings.Cut(version, "+")
			_, fixedBuild, hasFixedBuild := strings.Cut(item, "+")
			if hasInstalledBuild != hasFixedBuild || installedBuild != fixedBuild {
				continue
			}
			return unaffected, false, true
		case -1:
			laterFix = true
		}
		if cmp > 0 && status == unaffected && !overlap {
			overlap = repoMatch(k, item, expr) == affected
		}
	}
	if status == unaffected && laterFix {
		// A publisher can give the last known affected release as well as a
		// later fix. A release in between is unresolved by these fields alone.
		upper, bounded := strings.CutPrefix(strings.TrimSpace(expr), "<")
		inclusive := strings.HasPrefix(upper, "=")
		upper = strings.TrimSpace(strings.TrimPrefix(upper, "="))
		if bounded && plainRelease.MatchString(upper) {
			if cmp, ok := compareRelease(k, version, upper); ok && (cmp > 0 || cmp == 0 && !inclusive) {
				return unknown, true, false
			}
		}
		if overlap {
			return unknown, true, false
		}
	}
	return status, false, false
}

// Some publishers put a list of comparisons in the CVE version field.
// Accept only explicit operators with concrete ecosystem version bounds.
func comparisonList(sys semver.System, expr string) bool {
	for _, item := range strings.Split(expr, ",") {
		bound := strings.TrimSpace(item)
		op := ""
		for _, prefix := range []string{">=", "<=", "==", ">", "<", "="} {
			if strings.HasPrefix(bound, prefix) {
				op = prefix
				break
			}
		}
		if op == "" {
			return false
		}
		if _, ok := parsed(sys, strings.TrimSpace(strings.TrimPrefix(bound, op))); !ok {
			return false
		}
	}
	return true
}

func (r interval) versionType() string {
	typ := strings.ToLower(strings.TrimSpace(r.Type))
	if typ == "semver 2.0.0" {
		return "semver"
	}
	return typ
}

// A CVE SemVer range starting at the literal "0" has no lower bound.
// It includes prereleases older than 0.0.0.
func (r interval) unboundedStart() bool {
	return r.Version == "0" && (r.Less != "" || r.Through != "") && r.versionType() == "semver"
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
		if r.Type == "" && comparisonList(sys, r.Version) {
			switch repoMatch(k, version, r.Version) {
			case affected:
				return knownStatus(r.Status), true
			case unaffected:
				return "", false
			default:
				return unknown, true
			}
		}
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
	typ := r.versionType()
	unbounded := r.unboundedStart()
	if typ == "semver" && !typedInterval(k, "semver") && !osType(k.Ecosystem) {
		// The publisher explicitly selected SemVer. Restrict its use in other
		// ecosystems to exact SemVer releases, including all interval endpoints.
		strict := coordinate{"cargo", k.Name}
		bounds := []string{version}
		if !unbounded {
			bounds = append(bounds, r.Version)
		}
		for _, v := range []string{r.Less, r.Through} {
			if v != "" && v != "*" {
				bounds = append(bounds, v)
			}
		}
		for _, ch := range r.Changes {
			bounds = append(bounds, ch.At)
		}
		for _, v := range bounds {
			if _, ok := releaseVersion(strict, v); !ok {
				return unknown, true
			}
		}
		k = strict
	}
	if !typedInterval(k, typ) {
		return unknown, true
	}
	low := 0
	if !unbounded {
		var ok bool
		low, ok = compareRelease(k, version, r.Version)
		if !ok {
			return unknown, true
		}
		if low < 0 {
			return "", false
		}
	}
	upper := r.Less
	if upper == "" {
		upper = r.Through
	}
	if upper == "" && low != 0 {
		return "", false
	}
	if upper != "" && upper != "*" {
		if !unbounded {
			order, ok := compareRelease(k, upper, r.Version)
			if !ok || order < 0 {
				return unknown, true
			}
		}
		cmp, ok := compareRelease(k, version, upper)
		if !ok {
			return unknown, true
		}
		if cmp > 0 || cmp == 0 && r.Less != "" {
			return "", false
		}
	}
	st := knownStatus(r.Status)
	last := ""
	for _, ch := range r.Changes {
		if !unbounded {
			low, ok := compareRelease(k, ch.At, r.Version)
			if !ok || low < 0 {
				return unknown, true
			}
		}
		if last != "" {
			cmp, ok := compareRelease(k, ch.At, last)
			if !ok || cmp <= 0 {
				return unknown, true
			}
		}
		cmp, ok := compareRelease(k, version, ch.At)
		if !ok {
			return unknown, true
		}
		if cmp >= 0 {
			st = knownStatus(ch.Status)
		}
		last = ch.At
	}
	return st, true
}

func cveMatch(c occurrence, a cveClaim) string {
	p := a.Product
	if p.PURL != "" {
		q, e := packageurl.FromString(p.PURL)
		if osType(c.Key.Ecosystem) {
			installed, err := packageurl.FromString(c.PURL)
			if e != nil || err != nil || q.Qualifiers.Map()["distro"] == "" || installed.Qualifiers.Map()["distro"] != q.Qualifiers.Map()["distro"] {
				return unknown
			}
			for _, field := range q.Qualifiers {
				if installed.Qualifiers.Map()[field.Key] != field.Value {
					return unknown
				}
			}
		} else if e != nil || len(q.Qualifiers) > 0 {
			return unknown
		}
		if q.Subpath != "" {
			return unknown
		}
		if q.Version != "" && q.Version != c.Version {
			return unknown
		}
	}
	if _, ok := releaseVersion(c.Key, c.Version); !ok {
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
	// Additional platform or CPE conditions can restrict an affected version.
	// They cannot bring a version outside every range into an opt-in range.
	if a.Conditional || len(p.Platforms)+len(p.Modules)+len(p.Files)+len(p.Routines) > 0 {
		if state == "" && p.Default == unaffected && len(p.Versions) > 0 {
			return unaffected
		}
		return unknown
	}
	if state != "" {
		return state
	}
	if a.RepositoryAdvisory != "" && p.Default == "" {
		return "" // No explicit claim for this version to add to the upstream assessment.
	}
	return knownStatus(p.Default)
}

// An affected interval is less specific than the upstream's exact fixed
// release. Preserve an explicit affected release or a change at that release.
func broadCVEClaim(c occurrence, p *cveProduct) bool {
	if p == nil {
		return false
	}
	if p.PURL != "" {
		if identity, err := packageurl.FromString(p.PURL); err == nil && identity.Version != "" {
			return false
		}
	}
	for _, r := range p.Versions {
		if st, applies := intervalMatch(c.Key, c.Version, r); !applies || st != affected {
			continue
		}
		// An inclusive boundary or a change can identify this very release.
		// Keep that disagreement instead of resolving it by specificity.
		if len(r.Changes) > 0 {
			return false
		}
		if !r.unboundedStart() {
			for term := range strings.SplitSeq(r.Version, ",") {
				bound := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(term), "<>="))
				if cmp, ok := compareRelease(c.Key, c.Version, bound); ok && cmp == 0 {
					return false
				}
			}
		}
		if r.Through != "" {
			if cmp, ok := compareRelease(c.Key, c.Version, r.Through); ok && cmp == 0 {
				return false
			}
		}
	}
	return true
}

type Evidence struct {
	Published  string      `json:"publishedAt,omitempty"`
	Observed   string      `json:"observedAt,omitempty"`
	Related    []string    `json:"related,omitempty"`
	RSSRelated []string    `json:"relatedFromRSS,omitempty"`
	OSVQuery   *osvQuery   `json:"osvQuery,omitempty"`
	Aliases    []string    `json:"aliases,omitempty"`
	SourceURLs []string    `json:"sourceUrls,omitempty"`
	OSVRanges  []osvRange  `json:"osvRanges,omitempty"`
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
	rangeGap   bool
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
	Target    string `json:"target,omitempty"`
	Component string `json:"componentId,omitempty"`
	Source    string `json:"source"`
	Reason    string `json:"reason"`
}

// Counts are per occurrence. A successful lookup may return zero advisories.
type SourceCoverage struct {
	NoSourceCheck     int `json:"noSourceCheck"`
	Occurrences       int `json:"occurrences"`
	RepositoryChecked int `json:"repositoryChecked"`
	CVEIndexSearched  int `json:"cveIndexSearched"`
	OSVChecked        int `json:"osvChecked"`
	RPMFeedsChecked   int `json:"rpmFeedsChecked"`
}
type Report struct {
	// Source or query to last successful check time. An empty time means unknown.
	RefreshFailures     map[string]string          `json:"refreshFailures,omitempty"`
	CoverageByEcosystem map[string]*SourceCoverage `json:"coverageByEcosystem,omitempty"`
	VendorFeeds         map[string]rpmFeed         `json:"vendorFeeds,omitempty"`
	OSVCheckedAt        map[string]string          `json:"osvCheckedAt,omitempty"`
	Sources             []string                   `json:"sources"`
	CVERecords          int                        `json:"cveRecords,omitempty"`
	CVEIndexedClaims    int                        `json:"cveIndexedClaims,omitempty"`
	ThresholdMet        bool                       `json:"thresholdMet"`
	InventoryDigest     string                     `json:"inventoryDigest"`
	SnapshotDigest      string                     `json:"snapshotDigest"`
	CVECheckedAt        string                     `json:"cveCheckedAt,omitempty"`
	CVERevision         string                     `json:"cveRevision,omitempty"`
	Repositories        map[string]string          `json:"repositoryCheckedAt,omitempty"`
	Packages            int                        `json:"occurrences"`
	Findings            []Finding                  `json:"findings"`
	Issues              []Issue                    `json:"issues"`
	Partial             bool                       `json:"partial"`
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

func match(c occurrence, s Snapshot, cves []cveClaim, byAdvisory map[string][]cveClaim) ([]Finding, []Issue) {
	var issues []Issue
	groups := map[string][]Evidence{}
	rangeGaps := map[string]bool{}
	listedFixes := map[string]bool{}
	unmatchedCVEs := map[string]bool{}
	if c.IdentityIssue != "" {
		issues = append(issues, Issue{Component: c.ID, Source: "identity", Reason: c.IdentityIssue})
	}
	if _, ok := releaseVersion(c.Key, c.Version); !ok && !(c.Key.Ecosystem == "githubactions" && fullGitCommit.MatchString(c.Version)) && c.Commit == "" {
		issues = append(issues, Issue{Component: c.ID, Source: "identity", Reason: "unresolved package version"})
	}
	if s.RepositoryEnabled && len(c.Repositories) == 0 && (!osType(c.Key.Ecosystem) || !s.CVEEnabled && s.OSV == nil) {
		issues = append(issues, Issue{Component: c.ID, Source: "repository", Reason: "no GitHub upstream identified"})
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
				issues = append(issues, Issue{Component: c.ID, Source: repo, Reason: a.ID + " has no affected package entries"})
				continue
			}
			link := repositoryAdvisoryURL(repo, a.ID)
			if s.CVEEnabled && explicit && len(c.Repositories) == 1 && c.IdentityIssue == "" && !a.CachedOnly && cveID.MatchString(a.CVE) && a.singlePackage() == c.Key {
				for _, claim := range byAdvisory[link] {
					p := claim.Product
					if claim.ID == a.CVE && normalized(c.Key.Ecosystem, p.Product) == c.Key && (p.Name == "" || normalized(c.Key.Ecosystem, p.Name) == c.Key) {
						cves = append(cves, claim)
					}
				}
			}
			for _, p := range a.Packages {
				runtimeProduct := c.Key.Ecosystem == "binary" && repo == runtimeRepository(c.Component) && strings.EqualFold(p.Package.Name, c.Name) && (p.Package.Ecosystem == "" || p.Package.Ecosystem == "other")
				otherProduct := explicit && len(c.Repositories) == 1 && p.Package.Name == c.Key.Name && (p.Package.Ecosystem == "other" || p.Package.Ecosystem == "") && (c.Key.Ecosystem == "shards" || c.Key.Ecosystem == "conan" || c.Key.Ecosystem == "conda" || c.Key.Ecosystem == "cocoapods" || c.Key.Ecosystem == "jsr" || c.Key.Ecosystem == "julia" || c.Key.Ecosystem == "hackage" || c.Key.Ecosystem == "cran")
				swiftProduct := p.Package.Ecosystem == "swift" && c.Key.Ecosystem == "swift" && coordinateRepo(c.Key) == repo && (strings.EqualFold(c.Key.Name, normalized("swift", p.Package.Name).Name) || strings.EqualFold(p.Package.Name, strings.TrimPrefix(repo, strings.Split(repo, "/")[0]+"/")))
				if p.Package.Name == "" || p.Package.Ecosystem == "" && !runtimeProduct && !otherProduct {
					issues = append(issues, Issue{Component: c.ID, Source: repo, Reason: a.ID + " has an incomplete package identity"})
					continue
				}
				if !runtimeProduct && !otherProduct && !swiftProduct && normalized(p.Package.Ecosystem, p.Package.Name) != c.Key {
					continue
				}
				status, gap, fixed := repositoryAssessment(c.Key, c.Version, p.Range, p.Fixed)
				trusted := explicit && len(c.Repositories) == 1 && c.IdentityIssue == ""
				if a.CachedOnly || (fixed || status == affected) && !trusted {
					status = unknown
				} else if fixed {
					if rec.Issue == "" {
						listedFixes[link] = true
					} else {
						status = unknown
					}
				}
				ev := Evidence{Source: "github-repository", ID: a.ID, Publisher: repo, URL: link, Status: status, Severity: a.Severity, Range: p.Range, Fixed: p.Fixed, Published: a.Published, Updated: a.Updated, Digest: a.Digest}
				ev.rangeGap = gap && trusted && !a.CachedOnly && rec.Issue == ""
				if rec.Issue == "" && !a.CachedOnly {
					ev.Observed = rec.Checked
				}
				key := a.ID
				if cveID.MatchString(a.CVE) {
					key = a.CVE
					if s.CVEEnabled && s.CVE.Records > 0 {
						unmatchedCVEs[key] = true
					}
				}
				if gap {
					rangeGaps[key] = true
				}
				groups[key] = append(groups[key], ev)
			}
		}
	}
	for _, a := range cves {
		delete(unmatchedCVEs, a.ID)
		status := cveMatch(c, a)
		if status == "" {
			continue
		}
		if s.CVE.CachedOnly || status == affected && c.IdentityIssue != "" {
			status = unknown
		}
		if status == unaffected {
			delete(rangeGaps, a.ID)
		}
		groups[a.ID] = append(groups[a.ID], Evidence{Source: "cvelistV5", ID: a.ID, Publisher: a.Provider, URL: "https://www.cve.org/CVERecord?id=" + a.ID, Status: status, Severity: a.Severity, Published: a.Published, Updated: a.Updated, Digest: a.Digest, Observed: s.CVE.Checked, Conditions: &a.Product})
	}
	for id := range unmatchedCVEs {
		reason := "no matching CVE List product for the upstream advisory in this revision"
		if !s.CVE.RepositoryLinks {
			reason = "legacy CVE data lacks repository links; refresh with --network allow or --cve-list"
		}
		issues = append(issues, Issue{Component: c.ID, Source: id, Reason: reason})
	}
	vendorFeeds, _ := rpmFeeds(c)
	if s.RPM != nil {
		for _, ev := range s.RPM.Matches[c.ID] {
			groups[ev.ID] = append(groups[ev.ID], ev)
		}
		if len(vendorFeeds) == 0 && !s.RepositoryEnabled && !s.CVEEnabled && s.OSV == nil {
			issues = append(issues, Issue{Component: c.ID, Source: "rpm-updateinfo", Reason: "no supported RPM vendor repository for this occurrence"})
		}
	}
	if s.OSV != nil && (len(vendorFeeds) == 0 || s.RPM == nil) {
		issues = append(issues, addOSVMatches(c, s.OSV, groups, rangeGaps)...)
	}
	var found []Finding
	for id, ev := range groups {
		slices.SortStableFunc(ev, func(a, b Evidence) int {
			return strings.Compare(a.Source+a.Publisher+a.ID+a.Range, b.Source+b.Publisher+b.ID+b.Range)
		})
		// Disjoint vulnerable ranges within an advisory are alternatives.
		// A verified exact fix wins over range-only claims for this advisory.
		hasFix := slices.ContainsFunc(ev, func(e Evidence) bool { return listedFixes[e.URL] })
		precedence := []string{unaffected, unknown, affected, conflicting}
		byRecord := map[string]string{}
		sev := "unknown"
		for _, e := range ev {
			if e.rangeGap && !rangeGaps[id] {
				// A current CVE record explicitly excludes this version.
				continue
			}
			key := e.Source + "/" + e.Publisher + "/" + e.ID
			prev := byRecord[key]
			st := e.Status
			if listedFixes[e.URL] || hasFix && st == affected && broadCVEClaim(c, e.Conditions) {
				st = unaffected
			}
			if slices.Index(precedence, st) > slices.Index(precedence, prev) {
				byRecord[key] = st
			}
			if (e.Status == affected || e.Status == conflicting) && severityRank(e.Severity) > severityRank(sev) {
				sev = e.Severity
			}
		}
		states := map[string]bool{}
		for _, st := range byRecord {
			states[st] = true
		}
		st := unknown
		switch {
		case states[conflicting] || states[affected] && states[unaffected]:
			st = conflicting
		case states[affected]:
			st = affected
		case hasFix || !states[unknown] && !rangeGaps[id]:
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
			reason := fmt.Sprintf("advisory assessment: %s", st)
			if st == unknown && rangeGaps[id] {
				reason += ": the published range does not establish the status of this release before a listed fix"
			}
			issues = append(issues, Issue{Component: c.ID, Source: id, Reason: reason})
		}
	}
	return found, issues
}
