package integration_test

import (
	"crypto/md5"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/oci"
	"github.com/Pirikara/Ravel/internal/model"
)

type imageEvidenceCase struct {
	layers               []ociTestLayer
	otherFirst, conflict bool
	archive              int
}

// The low digits correspond to Evidence.lean. For each binary, header and
// digest the three states are removed, original and replaced.
func renderImageEvidence(index int, native, jar []byte) imageEvidenceCase {
	i := index
	pick := func(n int) int { v := i % n; i /= n; return v }
	bin, hdr, tool, hash, list, archive, order := pick(3), pick(3), pick(3), pick(3), pick(2), pick(4), pick(2)
	low := []ociTestEntry{
		{name: "var/lib/dpkg/status", data: []byte(strings.ReplaceAll(elfOwnerStatus, "arm64", "amd64"))},
		{name: "var/lib/dpkg/info/quartz-tools:amd64.list", data: []byte("/" + elfOwnerTool + "\n")},
		{name: "var/lib/dpkg/info/quartz-tools:amd64.md5sums", data: fmt.Appendf(nil, "%x  %s\n", md5.Sum(native), elfOwnerTool)},
		{name: elfOwnerTool, mode: 0755, data: native},
		{name: ociNodeBinaryPath, mode: 0755, data: ociTestNodeRuntimeELF("24.22.1")},
		{name: ociNodeHeaderPath, data: ociTestNodeVersionHeader(24, 22, 1)},
		{name: "opt/app/a.jar", data: jar}}
	up := []ociTestEntry{{name: "info", data: []byte("demo")}}
	add := func(name string, data []byte) { up = append(up, ociTestEntry{name: name, data: data, mode: 0755}) }
	if bin == 0 {
		add("usr/local/bin/.wh.node", nil)
	} else if bin == 2 {
		add(ociNodeBinaryPath, ociTestNodeRuntimeELF("24.22.2"))
	}
	if hdr == 0 {
		add("usr/local/include/node/.wh.node_version.h", nil)
	} else if hdr == 2 {
		add(ociNodeHeaderPath, ociTestNodeVersionHeader(24, 22, 2))
	}
	updated := append(slices.Clone(native), 0)
	if tool == 0 {
		add("usr/bin/.wh.quartz", nil)
	} else if tool == 2 {
		add(elfOwnerTool, updated)
	}
	if hash == 0 {
		add("var/lib/dpkg/info/.wh.quartz-tools:amd64.md5sums", nil)
	} else if hash == 2 {
		add("var/lib/dpkg/info/quartz-tools:amd64.md5sums", fmt.Appendf(nil, "%x  %s\n", md5.Sum(updated), elfOwnerTool))
	}
	if list == 0 {
		add("var/lib/dpkg/info/.wh.quartz-tools:amd64.list", nil)
	}
	switch archive {
	case 0:
		add("opt/app/.wh.a.jar", nil)
	case 2:
		add("opt/app/b.jar", jar)
	case 3:
		add("opt/app/a.jar", []byte("unreadable"))
	}

	return imageEvidenceCase{
		layers:     []ociTestLayer{{entries: low}, {entries: up}},
		otherFirst: order == 1, conflict: bin != 0 && hdr != 0 && bin != hdr, archive: archive,
	}
}

func (c imageEvidenceCase) check(doc model.Document, row, jarHash string) error {
	owner := row[1]
	expectedIssues := map[string]bool{
		"standalone_elf_digest_mismatch":  owner == 'D',
		"standalone_elf_owner_unverified": owner == 'U',
		"node_runtime_version_mismatch":   c.conflict,
		"java_installed_archive_invalid":  c.archive == 3,
	}
	for name, want := range expectedIssues {
		if got := slices.ContainsFunc(doc.Coverage.Issues, func(issue model.Issue) bool { return issue.Code == name }); got != want {
			return fmt.Errorf("issue %s: got %t, want %t", name, got, want)
		}
	}
	var node, elfCount, owned, pkg, jars int
	for _, component := range doc.Components {
		switch {
		case component.Name == "quartz-tools":
			pkg++
			for _, e := range component.Evidence {
				if e.Method == "matched-file-digest" {
					owned++
				}
			}
		case component.Name == "node":
			node++
			if component.Version != "24.22."+row[:1] {
				return fmt.Errorf("unexpected Node version %q, binary state %c", component.Version, row[0])
			}
		case strings.HasPrefix(component.ID, "standalone-elf:") || strings.HasPrefix(component.ID, "elf-package:"):
			elfCount++
		case component.PURL == "pkg:maven/com.example/sample@1.0.0":
			jars++
			if len(component.Hashes) != 1 || component.Hashes[0].Alg != "SHA-256" || component.Hashes[0].Content != jarHash {
				return fmt.Errorf("unexpected JAR hashes %v", component.Hashes)
			}
		default:
			return fmt.Errorf("unexpected component %q (%s)", component.Name, component.Context)
		}
	}
	if pkg != 1 || owned > 1 || elfCount > 1 || (owned == 1) != (owner == 'M') || (elfCount == 1) != (owner != 'A' && owner != 'M') {
		return fmt.Errorf("ownership %c: packages=%d matched digests=%d independent ELF=%d", owner, pkg, owned, elfCount)
	}
	if node > 1 || (node == 1) != (row[0] != '0') {
		return fmt.Errorf("Node state %c: got %d runtimes", row[0], node)
	}
	if want := [...]int{0, 1, 2, 0}[c.archive]; jars != want {
		return fmt.Errorf("JAR occurrences: got %d, want %d", jars, want)
	}
	return nil
}

func TestOCIModelOwnership(t *testing.T) {
	native := metadataELF(t, `{"name":"build-suite","version":"4.0","type":"deb"}`, 0)
	binary.LittleEndian.PutUint16(native[18:20], uint16(elf.EM_X86_64))
	jar := javaFixtureArchive(t, "java-jar-basic", "sample.jar")
	jarHash := fmt.Sprintf("%x", sha256.Sum256(jar))
	var other ociTestDescriptor
	runImageModel(t, "ownership", 3*3*3*3*2*4*2, []string{"012", "AMSUD"}, []string{"amd64"}, func(layout string, index int, row, variant string) error {
		if index == 0 {
			// This registration must never leak into the requested architecture.
			other = ociTestImage(t, layout, "linux", "arm64", []ociTestLayer{{entries: []ociTestEntry{
				{name: "opt/other/.registry/arm.reg", data: pearRecord("Arm", "pear.php.net", "9.9.9")},
			}}})
		}
		c := renderImageEvidence(index, native, jar)
		im := ociTestImage(t, layout, "linux", variant, c.layers)
		if c.otherFirst {
			ociTestIndex(t, layout, other, im)
		} else {
			ociTestIndex(t, layout, im, other)
		}
		doc, err := oci.Collect(layout, "demo", "linux/"+variant)
		if err != nil {
			return err
		}
		if err := c.check(doc, row, jarHash); err != nil {
			return err
		}
		_, _, err = modelExports(doc)
		return err
	})
}
