package awsinventory

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/common"
)

func TestLambdaZIPVerifiedBeforeInventory(t *testing.T) {
	var archive bytes.Buffer
	w := zip.NewWriter(&archive)
	files := map[string]string{
		"demo-1.0.dist-info/METADATA":               "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n\n",
		"python/leaf-2.0.dist-info/METADATA":        "Metadata-Version: 2.1\nName: leaf\nVersion: 2.0\n\n",
		"python/leaf-2.0.dist-info/direct_url.json": `{"url":"https://packages.example/leaf.whl","archive_info":{}}`,
		"nodejs/node_modules/helper/package.json":   `{"name":"helper","version":"3.0.0"}`,
		"readme.md": "no packages",
	}
	for name, data := range files {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = entry.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(archive.Bytes()) }))
	defer server.Close()
	hash := sha256.Sum256(archive.Bytes())
	var dst bytes.Buffer
	size, err := fetchZIP(t.Context(), server.Client(), &dst, server.URL, base64.StdEncoding.EncodeToString(hash[:]))
	if err != nil {
		t.Fatal(err)
	}
	s := inventory{doc: common.NewDocument("lambda", "demo", "aws", nil), nodes: map[string]string{}, links: map[[2]string]bool{}}
	if err := s.scanZIP("root", "test:version", bytes.NewReader(dst.Bytes()), size); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, c := range s.doc.Components {
		if c.Kind == "package" {
			found[c.Name] = c.Version
		}
	}
	if len(found) != 3 || found["demo"] != "1.0" || found["leaf"] != "2.0" || found["helper"] != "3.0.0" {
		t.Fatalf("unexpected inventory: %v", found)
	}
	if len(s.doc.Origins) != 1 || s.doc.Origins[0].SafeURL != "https://packages.example/leaf.whl" || s.doc.Origins[0].Status != "recorded_in_install_metadata" {
		t.Fatalf("missing recorded Python source: %+v", s.doc.Origins)
	}
	wrong := sha256.Sum256([]byte("other deployment"))
	dst.Reset()
	if _, err = fetchZIP(t.Context(), server.Client(), &dst, server.URL, base64.StdEncoding.EncodeToString(wrong[:])); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
}

func TestLambdaZIPGoExecutable(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"go.mod":                          "module example.org/test-function\n\ngo 1.24\n\nrequire example.org/leaf v1.2.3\n",
		"main.go":                         "package main\nimport \"example.org/leaf\"\nfunc main() { println(leaf.Value) }\n",
		"vendor/modules.txt":              "# example.org/leaf v1.2.3\n## explicit; go 1.24\nexample.org/leaf\n",
		"vendor/example.org/leaf/leaf.go": "package leaf\nconst Value = 1\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	compiler := filepath.Join(runtime.GOROOT(), "bin", "go")
	build := exec.Command(compiler, "build", "-mod=vendor", "-buildvcs=false", "-o", "bootstrap", ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v: %s", err, out)
	}
	binary, err := os.ReadFile(filepath.Join(dir, "bootstrap"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range map[string][]byte{"bootstrap": binary, "extensions/worker": binary, "data.txt": []byte("ordinary data"), "lib/native": []byte("\x7fELF without Go build information")} {
		member, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	s := inventory{doc: common.NewDocument("function", "test", "aws", nil)}
	const scope = "function@sha256:fixture"
	if err := s.scanZIP("root", scope, bytes.NewReader(buf.Bytes()), int64(buf.Len())); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"bootstrap", "extensions/worker"} {
		p := scope + "!/" + member
		application, leaf, stdlib := "", "", ""
		for _, c := range s.doc.Components {
			if len(c.Evidence) == 0 || c.Evidence[0].InputPath != p {
				continue
			}
			switch {
			case c.Kind == "application" && c.Name == filepath.Base(member):
				application = c.ID
			case c.Name == "example.org/leaf" && c.Version == "v1.2.3" && c.PURL == "pkg:golang/example.org/leaf@v1.2.3":
				leaf = c.ID
			case c.Name == "stdlib" && strings.HasPrefix(c.Version, "go1."):
				stdlib = c.ID
			}
		}
		linked := map[string]bool{}
		for _, e := range s.doc.Edges {
			if e.From == application && e.Kind == "embedded" {
				linked[e.To] = true
			}
		}
		if application == "" || !linked[leaf] || !linked[stdlib] {
			t.Fatalf("unlinked Go build metadata for %s", member)
		}
	}
	if len(s.doc.Components) != 6 {
		t.Fatalf("unexpected component count: %d", len(s.doc.Components))
	}
}
