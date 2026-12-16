package graphmodel

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/apk"
	"github.com/Pirikara/Ravel/internal/collectors/dpkg"
	"github.com/Pirikara/Ravel/internal/collectors/npm"
	"github.com/Pirikara/Ravel/internal/collectors/nuget"
	"github.com/Pirikara/Ravel/internal/collectors/python"
	"github.com/Pirikara/Ravel/internal/model"
)

func checkDiagnostics(t *testing.T, mask int, doc model.Document, want []string) {
	t.Helper()
	var got []string
	for _, issue := range doc.Coverage.Issues {
		if issue.Code != "missing_source" {
			got = append(got, issue.Code)
		}
	}
	state := "complete_for_scope"
	if len(want) > 0 {
		state = "partial"
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || doc.Coverage.GraphState != state {
		t.Fatalf("mask=%#x: diagnostics got %s %v want %s %v", mask, doc.Coverage.GraphState, got, state, want)
	}
}

// A provider's own version deliberately differs from its advertised version.
// Debian compares epochs before upstream versions. APK compares revisions.
func TestVirtualProviders(t *testing.T) {
	for _, manager := range []string{"dpkg", "apk"} {
		t.Run(manager, func(t *testing.T) {
			for mask := range 8 {
				var records, targets []string
				var ambiguity string
				if manager == "dpkg" {
					const group = "service (>= 1:2.0-1) | fallback"
					const status = "\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0-1\n"
					offer := "service (= 99.0-1)"
					if mask&1 != 0 {
						offer = "service (= 1:2.0-1)"
					}
					arch := "arm64"
					if mask&2 != 0 {
						arch = "amd64"
					}
					records = []string{
						"Package: client" + status + "Depends: " + group + "\n",
						"Package: server" + strings.Replace(status, "amd64", arch, 1) + "Provides: " + offer + "\n",
					}
					if mask&3 == 3 {
						targets = append(targets, "server")
					}
					if mask&4 != 0 {
						records = append(records, "Package: fallback"+status)
						targets = append(targets, "fallback")
					}
					ambiguity = "alternative=" + group
				} else {
					const status = "\nV:3.0-r0\nA:x86_64\n"
					offer := [...]string{"service", "service=2.0-r0", "service=2.0-r1", "service=2.0-r2"}[mask&3]
					records = []string{"P:client" + status + "D:service>=2.0-r1 !absent\n", "P:server" + status + "p:" + offer + "\n"}
					if mask&2 != 0 {
						targets = append(targets, "server")
					}
					if mask&4 != 0 {
						records = append(records, "P:fallback"+status+"p:service=3.0-r0\n")
						targets = append(targets, "fallback")
					}
					ambiguity = "provider=service"
				}
				for order := range 2 {
					if order == 1 {
						slices.Reverse(records)
					}
					data := []byte(strings.Join(records, "\n") + "\n")
					var doc model.Document
					var err error
					if manager == "dpkg" {
						doc, err = dpkg.CollectBytes(data, "var/lib/dpkg/status", "root")
					} else {
						doc, err = apk.CollectBytes(data, "lib/apk/db/installed", "root")
					}
					if err != nil {
						t.Fatalf("mask=%#x: %v", mask, err)
					}
					checkProviders(t, mask, doc, targets, ambiguity)
				}
			}
		})
	}
}

func checkProviders(t *testing.T, mask int, doc model.Document, targets []string, ambiguity string) {
	t.Helper()
	var issues []string
	condition := ""
	switch len(targets) {
	case 0:
		issues = []string{"unresolved_dependency"}
	case 2:
		issues = []string{"conditional_graph"}
		condition = ambiguity
	}
	checkDiagnostics(t, mask, doc, issues)
	labels := map[string]string{"root": "root"}
	var want, got facts
	for _, name := range []string{"client", "server", "fallback"} {
		if name == "fallback" && mask&4 == 0 {
			continue
		}
		want.add("node", name)
		want.add("root", name, "installed", "")
	}
	for _, name := range targets {
		want.add("client", name, "depends_on", condition)
	}
	for _, c := range doc.Components {
		got.add("node", c.Name)
		labels[c.ID] = c.Name
	}
	for _, e := range doc.Edges {
		got.add(labels[e.From], labels[e.To], e.Kind, e.Condition)
	}
	got.check(t, mask, "providers", want)
	checkProjection(t, mask, doc, true)
}

// Preserve the declared marker and role without selecting the host environment.
func TestUVConditions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "uv.lock")
	for i, marker := range []string{"sys_platform == 'win32'", "platform_machine == 'aarch64'", "python_version >= '3.12'"} {
		for j, role := range []struct{ key, condition string }{
			{"dependencies", ""}, {"optional-dependencies.gui", " && extra=gui"}, {"dependency-groups.test", " && group=test"},
		} {
			mask := i*3 + j
			root := fmt.Sprintf(`[[package]]
name = "app"
version = "1.0.0"
source = { virtual = "." }
%s = [{ name = "leaf", marker = %q }]
`, role.key, marker)
			leaf := `[[package]]
name = "leaf"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
`
			for _, body := range []string{root + leaf, leaf + root} {
				if err := os.WriteFile(file, []byte("version = 1\nrevision = 1\nrequires-python = \">=3.10\"\n"+body), 0600); err != nil {
					t.Fatal(err)
				}
				doc, err := python.CollectUV(file, "root")
				if err != nil {
					t.Fatal(err)
				}
				checkDiagnostics(t, mask, doc, []string{"conditional_graph"})
				labels := map[string]string{"root": "root"}
				var got, want facts
				want.add("node", "app", "1.0.0")
				want.add("node", "leaf", "2.0.0")
				want.add("root", "app", "project", "")
				want.add("app", "leaf", "direct", marker+role.condition)
				for _, c := range doc.Components {
					got.add("node", c.Name, c.Version)
					labels[c.ID] = c.Name
				}
				for _, e := range doc.Edges {
					got.add(labels[e.From], labels[e.To], e.Kind, e.Condition)
				}
				got.check(t, mask, "markers", want)
				checkProjection(t, mask, doc, true)
			}
		}
	}
}

func TestLockBoundaries(t *testing.T) {
	for _, tc := range []struct {
		file, zero, future string
		collect            func(string, string) (model.Document, error)
	}{
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{}}}`, `{"lockfileVersion":999,"packages":{"":{}}}`, npm.Collect},
		{"packages.lock.json", `{"version":2,"dependencies":{"net8.0":{}}}`, `{"version":999,"dependencies":{"net8.0":{}}}`, nuget.Collect},
	} {
		t.Run(tc.file, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), tc.file)
			for mask, raw := range []string{tc.zero, "", tc.zero[:len(tc.zero)-1], tc.future} {
				if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
				doc, err := tc.collect(file, "root")
				if mask == 0 {
					if err != nil || len(doc.Components)+len(doc.Edges) != 0 {
						t.Fatalf("valid empty lock: %+v %v", doc, err)
					}
					checkDiagnostics(t, mask, doc, nil)
					checkProjection(t, mask, doc, true)
				} else if err == nil {
					t.Fatalf("mask=%#x: invalid input accepted as empty", mask)
				}
			}
		})
	}
}
