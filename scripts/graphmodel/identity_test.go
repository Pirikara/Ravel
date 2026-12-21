package graphmodel

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/npm"
	"github.com/Pirikara/Ravel/internal/collectors/nuget"
	"github.com/Pirikara/Ravel/internal/model"
)

// Encode object members separately so reversing the slice really changes
// record order on disk, including the relative order of parents and children.
func member(key string, value object) string {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%q:%s", key, raw)
}

type occurrence struct {
	name, version, platform, purl, download, digest string
}

type relation struct{ from, to, kind, condition string }

func checkOccurrences(t *testing.T, mask int, doc model.Document, want map[string]occurrence, edges []relation, issues []string) {
	t.Helper()
	byID := map[string]string{"root": "root"}
	seen := map[string]bool{}
	var sources, expected, got facts
	for _, c := range doc.Components {
		if c.ID == "" || byID[c.ID] != "" || len(c.Evidence) != 1 {
			t.Fatalf("mask=%#x: invalid occurrence %+v", mask, c)
		}
		key := c.Evidence[0].Pointer
		w, ok := want[key]
		if !ok || seen[key] || c.Name != w.name || c.Version != w.version || c.Platform != w.platform || c.PURL != w.purl {
			t.Fatalf("mask=%#x: occurrence %q got %s@%s %q %q want %+v", mask, key, c.Name, c.Version, c.Platform, c.PURL, w)
		}
		if w.download == "" && strings.HasPrefix(w.purl, "pkg:npm/") && c.PURLBasis != "ecosystem_inferred" {
			t.Fatalf("mask=%#x: occurrence %q got PURL basis %q, want ecosystem_inferred", mask, key, c.PURLBasis)
		}
		seen[key] = true
		byID[c.ID] = key
		if w.download != "" {
			sources.add("download_url", key, w.download, "declared", key)
		}
		var hashes []model.Hash
		if w.digest != "" {
			hashes = []model.Hash{{Alg: "SHA-512", Content: w.digest}}
		}
		if !slices.Equal(c.Hashes, hashes) {
			t.Fatalf("mask=%#x: integrity %q got %v want %v", mask, key, c.Hashes, hashes)
		}
	}
	if len(seen) != len(want) {
		t.Fatalf("mask=%#x: incomplete inventory %v", mask, seen)
	}
	for _, o := range doc.Origins {
		got.add(o.Kind, byID[o.Occurrence], o.SafeURL, o.Status, o.Evidence.Pointer)
	}
	got.check(t, mask, "origins", sources)
	got = nil
	for _, e := range doc.Edges {
		got.add(byID[e.From], byID[e.To], e.Kind, e.Condition)
	}
	for _, e := range edges {
		expected.add(e.from, e.to, e.kind, e.condition)
	}
	got.check(t, mask, "resolution", expected)
	checkDiagnostics(t, mask, doc, issues)
	checkProjection(t, mask, doc, true)
}

func checkOrders(t *testing.T, mask int, file string, collect func(string, string) (model.Document, error), prefix string, rows []string, want map[string]occurrence, edges []relation, issues []string) {
	t.Helper()
	for order := range 2 {
		if order == 1 {
			slices.Reverse(rows)
		}
		if err := os.WriteFile(file, []byte(prefix+strings.Join(rows, ",")+"}}"), 0600); err != nil {
			t.Fatal(err)
		}
		doc, err := collect(file, "root")
		if err != nil {
			t.Fatalf("mask=%#x: %v", mask, err)
		}
		checkOccurrences(t, mask, doc, want, edges, issues)
	}
}

func TestNpmOccurrences(t *testing.T) {
	file := filepath.Join(t.TempDir(), "package-lock.json")
	// Five independent bits select version, origin, content, alias and role.
	// The right branch varies while the left stays a valid exact dependency.
	for mask := range 32 {
		for i, selector := range []string{"exact", "caret", "conflict"} {
			rows := []string{member("", object{"name": "root", "version": "1.0.0", "dependencies": object{"left": "1.0.0", "right": "1.0.0"}})}
			want := map[string]occurrence{}
			var edges []relation
			var issues []string
			for _, parent := range []string{"left", "right"} {
				right := parent == "right"
				version, host, content, key := "1.4.0", "one", "a", "shared"
				field, kind, condition := "dependencies", "depends_on", ""
				if right {
					if mask&1 != 0 {
						version = "2.0.0"
					}
					if mask&2 != 0 {
						host = "two"
					}
					if mask&4 != 0 {
						content = "b"
					}
					if mask&8 != 0 {
						key = "renamed"
					}
					if mask&16 != 0 {
						field, kind, condition = "optionalDependencies", "optional", "optional"
					}
				}
				required := version
				if right {
					switch selector {
					case "caret":
						required = "^" + version[:1] + ".0.0"
					case "conflict":
						required = "^9.0.0"
					}
					if key == "renamed" {
						required = "npm:shared@" + required
					}
				}
				path := "node_modules/" + parent
				rows = append(rows, member(path, object{"version": "1.0.0", field: object{key: required}}))
				url := "https://" + host + ".example.invalid/shared.tgz"
				digest := sha512.Sum512([]byte(content))
				rows = append(rows, member(path+"/node_modules/"+key, object{"name": "shared", "version": version, "resolved": url, "integrity": "sha512-" + base64.StdEncoding.EncodeToString(digest[:])}))
				from := "/packages/node_modules~1" + parent
				to := from + "~1node_modules~1" + key
				want[from] = occurrence{name: parent, version: "1.0.0", purl: "pkg:npm/" + parent + "@1.0.0"}
				want[to] = occurrence{name: "shared", version: version, download: url, digest: fmt.Sprintf("%x", digest), purl: "pkg:npm/shared@" + version + "?download_url=https:%2F%2F" + host + ".example.invalid%2Fshared.tgz"}
				edges = append(edges, relation{"root", from, "direct", ""})
				if right && selector == "conflict" {
					issues = append(issues, "unresolved_dependency", "unreachable_graph")
					continue
				}
				edges = append(edges, relation{from, to, kind, condition})
				if condition != "" {
					issues = append(issues, "conditional_graph")
				}
			}
			checkOrders(t, 3*mask+i, file, npm.Collect, `{"lockfileVersion":3,"packages":{`, rows, want, edges, issues)
		}
	}
}

func TestNuGetOccurrences(t *testing.T) {
	file := filepath.Join(t.TempDir(), "packages.lock.json")
	// Different target frameworks can share a coordinate but not edges.
	for mask := range 8 {
		var rows []string
		want := map[string]occurrence{}
		var edges []relation
		issues := []string{"conditional_graph"}
		for _, tfm := range []string{"net8.0", "net9.0"} {
			version, dep := "1.0.0", "leaf"
			missing := false
			if tfm == "net9.0" {
				if mask&1 != 0 {
					version = "2.0.0"
				}
				if mask&2 != 0 {
					dep = "LEAF"
				}
				missing = mask&4 != 0
			}
			packages := object{"App": object{"type": "Direct", "resolved": "1.0.0", "dependencies": object{dep: "[" + version + "]"}}}
			prefix := "/dependencies/" + tfm + "/"
			want[prefix+"App"] = occurrence{name: "App", version: "1.0.0", platform: tfm, purl: "pkg:nuget/App@1.0.0"}
			edges = append(edges, relation{"root", prefix + "App", "direct", "tfm=" + tfm})
			if missing {
				issues = append(issues, "unresolved_dependency")
			} else {
				hash := sha512.Sum512([]byte(version))
				packages["leaf"] = object{"type": "Transitive", "resolved": version, "contentHash": base64.StdEncoding.EncodeToString(hash[:])}
				want[prefix+"leaf"] = occurrence{name: "leaf", version: version, platform: tfm, purl: "pkg:nuget/leaf@" + version, digest: fmt.Sprintf("%x", hash)}
				edges = append(edges, relation{prefix + "App", prefix + "leaf", "depends_on", "tfm=" + tfm})
			}
			rows = append(rows, member(tfm, packages))
		}
		checkOrders(t, mask, file, nuget.Collect, `{"version":2,"dependencies":{`, rows, want, edges, issues)
	}
}
