package vuln

import (
	"encoding/json"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestRepositoryRanges(t *testing.T) {
	for _, tc := range []struct{ eco, v, expr, want string }{
		{"npm", "1.2.3", ">= 1.0.0, < 2.0.0", affected},
		{"npm", "2.0.0", ">= 1.0.0, < 2.0.0", unaffected},
		{"npm", "1.2.3-beta.1", ">=1.2.3-beta.0 <1.2.3", affected},
		{"npm", "latest", "< 2.0.0", unknown},
		{"npm", "1.2.3", "", unknown},
		{"pypi", "1!2.0rc1", ">= 1!1.0, <= 1!2.0rc1", affected},
		{"pypi", "2.0.post1", ">= 2.0, < 3.0", affected},
		{"pypi", "2.0.0", "< 2.0", unaffected},
		{"pypi", "2.2.4", "3.1.0", unaffected},
		{"pypi", "3.1.0", "3.1.0", affected},
	} {
		if got := repoMatch(coordinate{tc.eco, "lib"}, tc.v, tc.expr); got != tc.want {
			t.Errorf("%s %s %q = %s, want %s", tc.eco, tc.v, tc.expr, got, tc.want)
		}
	}
}

func TestCVEVersionChanges(t *testing.T) {
	var a cveClaim
	err := json.Unmarshal([]byte(`{"affected":{"defaultStatus":"unaffected","versions":[{"version":"1.0.0","versionType":"semver","lessThan":"3.0.0","status":"affected","changes":[{"at":"1.5.0","status":"unaffected"},{"at":"2.0.0","status":"affected"}]}]}}`), &a)
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{"0.9.0": unaffected, "1.0.0": affected, "1.5.0": unaffected, "2.0.0": affected, "3.0.0": unaffected, "*": unknown} {
		c := occurrence{Component: model.Component{Version: v}, Key: coordinate{"npm", "lib"}}
		if got := cveMatch(c, a); got != want {
			t.Errorf("%s = %s, want %s", v, got, want)
		}
	}
}

func TestEvidenceForLocalArchiveAndSystemPackage(t *testing.T) {
	for _, collector := range []string{"npm-archive", "python-wheel"} {
		origins := []model.Origin{{Kind: "local", Evidence: model.Evidence{Method: "artifact-inspection", Collector: collector}}}
		if got := identityIssue(model.Component{}, origins); got != "" {
			t.Fatalf("%s archive: %s", collector, got)
		}
		origins[0].Evidence.Method = "manifest-analysis"
		if got := identityIssue(model.Component{}, origins); got == "" {
			t.Fatal("path dependency treated as registry distribution")
		}
	}
	c := model.Component{Evidence: []model.Evidence{{Method: "installed-file-ownership"}}}
	if identityIssue(c, nil) == "" {
		t.Fatal("OS backport status cannot be inferred from a language version")
	}
}

func TestSharedWorkloadAndEmbeddedPackage(t *testing.T) {
	kube := func(name string) model.Component {
		return model.Component{ID: name, Kubernetes: &model.KubernetesIdentity{Kind: "Deployment", Name: name}}
	}
	doc := model.Document{Components: []model.Component{kube("first"), kube("second"), kube("other"), {ID: "image", Image: &model.ImageIdentity{Reference: "demo@sha256:123"}}, {ID: "middle"}, {ID: "package"}}}
	doc.Edges = []model.Edge{
		{From: "first", To: "image", Kind: "depends_on"}, {From: "second", To: "image", Kind: "depends_on"},
		{From: "other", To: "image", Kind: "contains", Condition: "optional"},
		{From: "image", To: "middle", Kind: "contains"}, {From: "middle", To: "package", Kind: "embedded"},
		{From: "middle", To: "dependency", Kind: "depends_on"},
	}
	findings := []Finding{{Component: "package"}, {Component: "dependency"}}
	attachDeployments(doc, findings)
	ds := findings[0].Deployments
	if len(ds) != 3 || ds[0].Resource != "Deployment/first" || ds[1].Component != "image" || ds[2].Resource != "Deployment/second" || len(findings[1].Deployments) != 0 {
		t.Fatalf("%+v", findings)
	}
}
