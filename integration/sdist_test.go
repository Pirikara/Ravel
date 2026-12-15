package integration_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

const sdistInfo = "Metadata-Version: 2.3\nName: Example.Core\nVersion: 1.2.0rc1\nProject-URL: Source, https://github.com/example/example-core\nRequires-Dist: external-only\n\n"

type sdistMember struct{ name, body string }

func writeSdist(t *testing.T, dir, name string, entries ...sdistMember) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	w := tar.NewWriter(gz)
	for _, e := range entries {
		if err := w.WriteHeader(&tar.Header{Name: e.name, Size: int64(len(e.body)), Mode: 0644}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, name)
	if err := os.WriteFile(file, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestSdistCLI(t *testing.T) {
	const stem = "example_core-1.2.0rc1"
	root := t.TempDir()
	dist := filepath.Join(root, "dist")
	if err := os.Mkdir(dist, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "package-lock.json"), []byte("not a source input"), 0644); err != nil {
		t.Fatal(err)
	}
	file := writeSdist(t, dist, stem+".tar.gz",
		sdistMember{stem + "/pyproject.toml", "[project]\nname = 'Example.Core'\nversion='1.2.0rc1'\n"},
		sdistMember{stem + "/tests/PKG-INFO", "Name: Other\nVersion: 2\n"},
		sdistMember{stem + "/PKG-INFO", sdistInfo})
	writeSdist(t, root, "other-1.0.tar.gz", sdistMember{"other-1.0/lib/PKG-INFO", sdistInfo})
	writeSdist(t, root, "image-1.0.oci.tar.gz", sdistMember{"index.json", "{}"})
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	for _, args := range [][]string{{file}, {file, "--manager", "python-sdist"}, {root, "--all", "--recursive", "--include-archives"}} {
		result, err := exec.Command(executable, append([]string{"scan", args[0], "--format", "ravel-json"}, args[1:]...)...).Output()
		if err != nil {
			t.Fatal(err, string(result))
		}
		var doc model.Document
		if err := json.Unmarshal(result, &doc); err != nil || len(doc.Components) != 1 || len(doc.Edges) != 0 {
			t.Fatal(err, string(result))
		}
		c := doc.Components[0]
		if c.Kind != "package" || c.Name != "Example.Core" || c.Version != "1.2.0rc1" || c.PURL != "pkg:generic/pypi/example-core@1.2.0rc1" || len(c.Hashes) != 1 || c.Hashes[0].Content != hex.EncodeToString(sum[:]) || c.Evidence[0].Pointer != "/"+stem+"/PKG-INFO" {
			t.Fatal(c)
		}
		if len(doc.Development) != 1 || len(doc.Origins) != 1 || doc.Origins[0].Kind != "local" || !hasArchiveIssue(doc, "declared_dependencies_unresolved") || !hasArchiveIssue(doc, "distribution_source_unavailable") || hasArchiveIssue(doc, "collector_skipped_invalid_input") {
			t.Fatal(doc)
		}
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		output, err := exec.Command(executable, "scan", file, "--format", format).Output()
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal(output, &body); err != nil {
			t.Fatal(err)
		}
		validateMergedSBOMSchema(t, format, body)
	}
	for _, flag := range []string{"--output", "--report"} {
		cmd := exec.Command(executable, "scan", root, "--all", "--recursive", "--include-archives", flag, file)
		if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatal(flag, err)
		}
	}
}

func TestSdistMetadataBoundaries(t *testing.T) {
	const stem = "example_core-1.2.0rc1"
	info := sdistMember{stem + "/PKG-INFO", sdistInfo}
	for name, entries := range map[string][]sdistMember{
		"duplicate":                {info, info},
		"nested":                   {{stem + "/child/PKG-INFO", sdistInfo}},
		"multiple roots":           {info, {"second/file.txt", ""}},
		"conflicting name":         {{info.name, strings.ReplaceAll(sdistInfo, "Example.Core", "Other")}},
		"conflicting version":      {{info.name, strings.ReplaceAll(sdistInfo, "1.2.0rc1", "3")}},
		"missing metadata version": {{info.name, "Name: Example.Core\nVersion: 1.2.0rc1\n"}},
		"multiple names":           {{info.name, "Name: Extra\n" + sdistInfo}},
		"oversized":                {{info.name, sdistInfo + strings.Repeat("a", 2<<20)}},
		"root mismatch":            {{"other-1.0/PKG-INFO", sdistInfo}},
	} {
		t.Run(name, func(t *testing.T) {
			file := writeSdist(t, t.TempDir(), stem+".tar.gz", entries...)
			if err := exec.Command(executable, "scan", file).Run(); err == nil {
				t.Fatal("accepted inconsistent distribution")
			}
		})
	}
	root := t.TempDir()
	file := writeSdist(t, root, stem+".tar.bz2", info)
	out, err := exec.Command(executable, "scan", file, "--format", "ravel-json").Output()
	var doc model.Document
	if err != nil || json.Unmarshal(out, &doc) != nil || len(doc.Components) != 1 || !hasArchiveIssue(doc, "archive_compression_mismatch") {
		t.Fatal(err, string(out))
	}
	wrong := writeSdist(t, root, "other-1.0.tar.gz", info)
	if err := exec.Command(executable, "scan", wrong).Run(); err == nil {
		t.Fatal("filename mismatch")
	}
	out, err = exec.Command(executable, "scan", root, "--all", "--recursive", "--include-archives", "--format", "ravel-json").Output()
	doc = model.Document{}
	if err != nil || json.Unmarshal(out, &doc) != nil || len(doc.Components) != 1 || !hasArchiveIssue(doc, "collector_skipped_invalid_input") {
		t.Fatal(err, string(out))
	}
	if err := exec.Command(executable, "scan", root, "--all", "--recursive").Run(); err == nil {
		t.Fatal("archive scan should be opt-in")
	}
}
