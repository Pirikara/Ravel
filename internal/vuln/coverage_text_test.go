package vuln

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestReportSourceCheckOverlapAndReplay(t *testing.T) {
	const checked = "2026-01-02T03:04:05Z"
	doc := model.Document{}
	for _, id := range []string{"first", "second", "third"} {
		doc.Components = append(doc.Components, model.Component{ID: id, Kind: "package", Name: "fixture-" + id, Version: "1.0.0", PURL: "pkg:npm/fixture-" + id + "@1.0.0"})
	}
	h, err := inventoryDigest(doc)
	if err != nil {
		t.Fatal(err)
	}
	s := Snapshot{Format: "ravel-advisories-2", Inventory: h, RepositoryEnabled: true,
		Development:  []model.Development{{Occurrence: "first", SafeURL: "https://github.com/example/first", Status: "declared"}},
		Repositories: map[string]repository{"example/first": {Checked: checked}},
		OSV:          &osvSource{Results: map[string]osvResult{}},
	}
	items, err := inventory(doc, s.Development)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		q, ok := osvCoordinate(item)
		if !ok {
			t.Fatal(item.ID)
		}
		result := osvResult{Query: q, Checked: checked}
		if item.ID == "third" {
			result.Issue = "cached result only"
			result.Stale = true
		}
		s.OSV.Results[q.key()] = result
	}
	r, err := Evaluate(doc, s)
	if err != nil {
		t.Fatal(err)
	}
	c := r.CoverageByEcosystem["npm"]
	if !r.Partial || len(r.Findings) != 0 || c == nil || c.Occurrences != 3 || c.RepositoryChecked != 1 || c.OSVChecked != 2 || c.NoSourceCheck != 1 {
		t.Fatalf("unexpected coverage: %+v", r)
	}
	text := Text(r)
	for _, part := range []string{"Coverage is partial", "2/3 occurrences (1 unchecked)", "Zero findings", checked, "NO CHECK", "github-repository", "osv"} {
		if !strings.Contains(text, part) {
			t.Fatalf("missing %q in %q", part, text)
		}
	}
	data, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(data), `"noSourceCheck":1`) {
		t.Fatal(string(data), err)
	}
	var saved Snapshot
	raw, err := json.Marshal(s)
	if err != nil || json.Unmarshal(raw, &saved) != nil {
		t.Fatal("snapshot round trip")
	}
	replayed, err := Evaluate(doc, saved)
	if err != nil || Text(replayed) != text {
		t.Fatal("report changed during replay", err)
	}
}

func TestReportSourceTimesAndZeroFindings(t *testing.T) {
	const checked = "2026-04-12T01:00:00Z"
	doc := model.Document{Components: []model.Component{{ID: "one", Kind: "package", Name: "fixture", PURL: "pkg:npm/fixture@1.0.0", Version: "1.0.0"}}}
	h, err := inventoryDigest(doc)
	if err != nil {
		t.Fatal(err)
	}
	s := Snapshot{Format: "ravel-advisories-2", Inventory: h, CVEEnabled: true, CVE: cveSource{Checked: checked, Records: 1}}
	r, err := Evaluate(doc, s)
	if err != nil || r.Partial || r.CVECheckedAt != checked || len(r.Findings) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	text := Text(r)
	if !strings.Contains(text, "1/1 occurrences (0 unchecked)") || !strings.Contains(text, checked) || strings.Contains(text, "ADVISORY") || strings.Contains(text, "partial") {
		t.Fatal(text)
	}
	data, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(data), `"cveCheckedAt":"`+checked+`"`) {
		t.Fatal(string(data), err)
	}
	s.Format = "ravel-advisories-1"
	s.CVE.Checked = ""
	legacy, err := Evaluate(doc, s)
	if err != nil || !strings.Contains(Text(legacy), "unavailable for this snapshot") || !strings.Contains(Text(legacy), "cvelistV5  unknown") {
		t.Fatal(Text(legacy), err)
	}
	if text := Text(Report{}); !strings.Contains(text, "No package occurrences") || strings.Contains(text, "0/0") {
		t.Fatal(text)
	}
}

func TestReportCoverageStableOrdering(t *testing.T) {
	r := Report{Sources: []string{"github-repository", "rpm-updateinfo"}, Packages: 2,
		Repositories:        map[string]string{"a": "2026-01-01T02:00:00+02:00", "b": "2026-01-01T01:00:00Z", "c": "invalid"},
		CoverageByEcosystem: map[string]*SourceCoverage{"pypi": {Occurrences: 1, RepositoryChecked: 1}, "deb": {Occurrences: 1, NoSourceCheck: 1}},
	}
	text := Text(r)
	if !strings.Contains(text, "2026-01-01T00:00:00Z to 2026-01-01T01:00:00Z") || !strings.Contains(text, "rpm-updateinfo  unknown") || strings.Index(text, "\ndeb ") >= strings.Index(text, "\npypi ") {
		t.Fatal(text)
	}
}

func TestReportUnsupportedOccurrenceIsUnchecked(t *testing.T) {
	doc := model.Document{Components: []model.Component{{ID: "unknown", Kind: "package", Name: "local-only"}}}
	h, err := inventoryDigest(doc)
	if err != nil {
		t.Fatal(err)
	}
	s := Snapshot{Format: "ravel-advisories-2", Inventory: h, CVEEnabled: true, CVE: cveSource{Records: 1}}
	r, err := Evaluate(doc, s)
	if err != nil || !r.Partial || r.Packages != 1 || len(r.Findings) != 0 {
		t.Fatalf("unexpected report: %+v %v", r, err)
	}
	if c := r.CoverageByEcosystem["unknown"]; c == nil || c.NoSourceCheck != 1 || c.CVEIndexSearched != 0 {
		t.Fatalf("unexpected coverage: %+v", c)
	}
	if text := Text(r); !strings.Contains(text, "0/1 occurrences (1 unchecked)") || !strings.Contains(text, "Coverage issues") {
		t.Fatal(text)
	}
}
