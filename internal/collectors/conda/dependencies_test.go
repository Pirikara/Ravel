package conda

import (
	"encoding/json"
	"path"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func dependencyRecord(t *testing.T, environment, name, version, build string, depends ...string) InstalledRecord {
	t.Helper()
	data, err := json.Marshal(installedMetadata{Name: name, Version: version, Build: build, Depends: depends})
	if err != nil {
		t.Fatal(err)
	}
	filename := path.Join(environment, "conda-meta", name+"-"+version+"-"+build+".json")
	_, record, err := CollectInstalledRecord(data, filename, "sample", filename)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestInstalledDependenciesStayInTheirEnvironment(t *testing.T) {
	core := dependencyRecord(t, "opt/main", "core", "1.0", "0", "leaf >=2", "__linux >=5", "missing >=1", "other[version='2']")
	leaf := dependencyRecord(t, "opt/main", "leaf", "2.4", "0")
	otherEnvironment := dependencyRecord(t, "opt/other", "leaf", "3.0", "0")
	var doc model.Document
	LinkInstalledDependencies(&doc, []InstalledRecord{core, leaf, otherEnvironment})
	if len(doc.Edges) != 1 || doc.Edges[0].From != core.id || doc.Edges[0].To != leaf.id ||
		doc.Edges[0].Kind != "depends_on" || doc.Edges[0].Condition != "conda_constraint=unverified;requirement=leaf >=2" ||
		doc.Edges[0].Evidence.Pointer != "/depends/0" || doc.Edges[0].Evidence.InputDigest != core.evidence.InputDigest {
		t.Fatalf("dependency scope or evidence lost: %#v", doc)
	}
	want := map[string]bool{"conda_virtual_requirement_unresolved": false, "unresolved_dependency": false, "conda_installed_dependency_invalid": false}
	for _, issue := range doc.Coverage.Issues {
		want[issue.Code] = true
	}
	for code, found := range want {
		if !found {
			t.Fatalf("missing issue %s: %#v", code, doc.Coverage.Issues)
		}
	}
}

func TestInstalledDependenciesDoNotGuessAmongBuildsOrPrefixes(t *testing.T) {
	core := dependencyRecord(t, "opt/main", "core", "1.0", "0", "leaf 2.* py*", "remote-only", "core")
	a := dependencyRecord(t, "opt/main", "leaf", "2.4", "py0")
	b := dependencyRecord(t, "opt/main", "leaf", "2.4", "py1")
	remote := dependencyRecord(t, "opt/other", "remote-only", "1.0", "0")
	var doc model.Document
	LinkInstalledDependencies(&doc, []InstalledRecord{core, a, b, remote})
	if len(doc.Edges) != 0 {
		t.Fatalf("invented dependency selection: %#v", doc.Edges)
	}
	if len(doc.Coverage.Issues) != 3 || doc.Coverage.Issues[0].Code != "ambiguous_dependency" {
		t.Fatalf("ambiguity not reported: %#v", doc.Coverage.Issues)
	}
}

func TestInstalledDependenciesRetainBuildConstraints(t *testing.T) {
	core := dependencyRecord(t, "", "core", "1.0", "0", "leaf 2.* py*")
	leaf := dependencyRecord(t, "", "leaf", "2.4", "py0")
	var doc model.Document
	LinkInstalledDependencies(&doc, []InstalledRecord{core, leaf})
	if len(doc.Edges) != 1 || !strings.HasSuffix(doc.Edges[0].Condition, "requirement=leaf 2.* py*") {
		t.Fatalf("build constraint was dropped: %#v", doc)
	}
}
