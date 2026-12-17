package enrich

import (
	"context"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestToolRegistryEvidence(t *testing.T) {
	const body = `{"name":"is-number","version":"7.0.0","dist":{"tarball":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"},"repository":"https://github.com/example/tool?key=redact"}`
	const registry = "https://registry.npmjs.org"
	for _, tc := range []struct {
		name, registry, download, status, issue string
		enable                                  bool
		requests                                int
	}{
		{"default", registry, "", "", "", false, 0},
		{"private", "https://mirror.example", "", "", "", true, 0},
		{"coordinate", registry, "", "registry_metadata_candidate", "", true, 1},
		{"matched", registry, npmTestTarball, "registry_metadata", "", true, 1},
		{"mismatched", registry, registry + "/other.tgz", "", "registry_metadata_artifact_mismatch", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tool := model.VersionRequirement{Name: "npm:is-number", Requirement: "7.0.0", Relation: "resolved", PURL: "pkg:npm/is-number@7.0.0", Sources: []model.ToolSource{{Kind: "registry", SafeURL: tc.registry}}}
			if tc.download != "" {
				tool.Sources = append(tool.Sources, model.ToolSource{Kind: "download_url", SafeURL: tc.download})
			}
			calls := 0
			doc, err := NPM(context.Background(), model.Document{Tools: []model.VersionRequirement{tool, tool}}, Options{RegistryURL: registry, Client: npmClient(t, body, 200, &calls), MaxRequests: 1, IncludeTools: tc.enable})
			if err != nil || calls != tc.requests || len(doc.Components)+len(doc.Development)+len(doc.Origins) != 0 {
				t.Fatalf("%d %v %+v", calls, err, doc)
			}
			if tc.issue != "" {
				if len(doc.Coverage.Issues) == 0 || doc.Coverage.Issues[0].Code != tc.issue {
					t.Fatal(doc.Coverage.Issues)
				}
			} else if len(doc.Coverage.Issues) > 0 {
				t.Fatal(doc.Coverage.Issues)
			}
			for _, v := range doc.Tools {
				if tc.status == "" {
					if len(v.Sources) != len(tool.Sources) {
						t.Fatal(v)
					}
					continue
				}
				s := v.Sources[len(v.Sources)-1]
				if s.Status != tc.status || s.SafeURL != "https://github.com/example/tool" || s.Evidence == nil || s.Evidence.Pointer != "/repository" || s.Evidence.ObservedAt == "" || !strings.HasPrefix(s.Evidence.InputDigest, "sha256:") {
					t.Fatalf("%+v", s)
				}
			}
		})
	}
}

func TestToolCandidateRegistriesAndBudget(t *testing.T) {
	calls := 0
	doc := model.Document{Tools: []model.VersionRequirement{
		{Name: "pypi:idna", PURL: "pkg:pypi/idna@3.10", Requirement: "3.10", Relation: "resolved", Sources: []model.ToolSource{{Kind: "registry", SafeURL: "https://pypi.org/simple"}}},
		{Name: "gem:example", PURL: "pkg:gem/example@1.2.3", Requirement: "1.2.3", Relation: "resolved", Sources: []model.ToolSource{{Kind: "registry", SafeURL: "https://rubygems.org"}}},
	}}
	doc, err := PyPI(context.Background(), doc, Options{RegistryURL: "https://pypi.org", Client: pyPITestClient(t, `{"info":{"name":"idna","version":"3.10","project_urls":{"Source":"https://github.com/example/idna"}}}`, &calls), MaxRequests: 1, IncludeTools: true})
	if err != nil || calls != 1 || len(doc.Tools[0].Sources) != 2 || doc.Tools[0].Sources[1].Evidence.Pointer != "/info/project_urls/Source" {
		t.Fatalf("%v %+v", err, doc)
	}
	doc, err = RubyGems(context.Background(), doc, Options{RegistryURL: "https://rubygems.org", Client: stubClient(t, `{"name":"example","version":"1.2.3","platform":"ruby","metadata":{"source_code_uri":"https://github.com/example/gem"}}`, 200, &calls), MaxRequests: 1, IncludeTools: true})
	if err != nil || calls != 2 || len(doc.Tools[1].Sources) != 2 || doc.Tools[1].Sources[1].Status != "registry_metadata_candidate" {
		t.Fatalf("%v %+v", err, doc)
	}
	combined := npmTestDocument("npm-lock")
	combined.Tools = []model.VersionRequirement{{Name: "npm:tool", PURL: "pkg:npm/tool@1.2.3", Requirement: "1.2.3", Relation: "resolved", Sources: []model.ToolSource{{Kind: "registry", SafeURL: "https://registry.npmjs.org"}}}}
	combined, err = NPM(context.Background(), combined, Options{RegistryURL: "https://registry.npmjs.org", Client: npmClient(t, `{"name":"is-number","version":"7.0.0","dist":{"tarball":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"},"repository":"https://github.com/example/tool"}`, 200, &calls), MaxRequests: 1, IncludeTools: true})
	if err != nil || calls != 3 || len(combined.Coverage.Issues) != 1 || combined.Coverage.Issues[0].Code != "registry_metadata_request_limit" {
		t.Fatalf("%v %+v", err, combined)
	}
}

func TestToolLookupRetryAndRedactedEvidence(t *testing.T) {
	const registry = "https://registry.npmjs.org"
	const body = `{"name":"is-number","version":"7.0.0","dist":{"tarball":"` + npmTestTarball + `"},"repository":"https://github.com/example/tool"}`
	for _, tc := range []struct {
		inputRedacted  bool
		response, want string
	}{
		{false, body, "registry_metadata"},
		{true, body, "registry_metadata_candidate"},
		{false, strings.Replace(body, ".tgz", ".tgz?build=other", 1), "registry_metadata_candidate"},
	} {
		tool := model.VersionRequirement{Name: "npm:is-number", Requirement: "7.0.0", Relation: "resolved", PURL: "pkg:npm/is-number@7.0.0", Scope: "app", Sources: []model.ToolSource{
			{Kind: "registry", SafeURL: registry}, {Kind: "download_url", SafeURL: npmTestTarball, Redacted: tc.inputRedacted},
		}}
		unrelated := model.Issue{Code: "registry_metadata_unavailable", Name: tool.Name, Scope: tool.Scope}
		doc := model.Document{Tools: []model.VersionRequirement{tool}, Coverage: model.Coverage{Issues: []model.Issue{unrelated}}}
		calls := 0
		for _, status := range []int{503, 503, 200} {
			var err error
			doc, err = NPM(context.Background(), doc, Options{IncludeTools: true, RegistryURL: registry, Client: npmClient(t, tc.response, status, &calls), MaxRequests: 1})
			if err != nil || status == 503 && len(doc.Coverage.Issues) != 2 {
				t.Fatalf("%v %+v", err, doc.Coverage.Issues)
			}
		}
		if len(doc.Coverage.Issues) != 1 || doc.Coverage.Issues[0] != unrelated || len(doc.Tools[0].Sources) != 3 || doc.Tools[0].Sources[2].Status != tc.want {
			t.Fatalf("%+v %+v", doc.Tools, doc.Coverage.Issues)
		}
	}
}
