package integration_test

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

// Mutate observations only after a clean baseline passes. Scanner or setup
// errors must never count as detecting an intentionally incorrect result.
func TestOCIModelControls(t *testing.T) {
	layout := ociTestLayout(t)
	detected := 0
	current := "baseline"
	defer func() { t.Logf("OCI_MODEL completed=%d total=12 case=%s", detected, current) }()
	reject := func(name string, err error) {
		t.Helper()
		current = name
		if err == nil {
			t.Fatalf("OCI model accepted %s", name)
		}
		detected++
		current = "baseline"
	}
	require := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal("OCI model baseline:", err)
		}
	}
	doc, err := modelImage(t, layout, renderImageLayers(0, "layered")...)
	require(err)
	inv := expectedImageInventory("111111")
	require(inv.native(doc))
	a, b, err := modelExports(doc)
	require(err)
	require(inv.cycloneDX(a))
	require(inv.spdx(b))
	missing := doc
	missing.Components = doc.Components[1:]
	reject("missing-component", inv.native(missing))
	first, second := &doc.Components[0], &doc.Components[1]
	first.Evidence, second.Evidence = second.Evidence, first.Evidence
	reject("swapped-evidence", inv.native(doc))
	first.Evidence, second.Evidence = second.Evidence, first.Evidence
	for i := range doc.Edges {
		doc.Edges[i].Condition = ""
	}
	reject("lost-condition", inv.native(doc))
	a.Dependencies = nil
	reject("lost-cyclonedx-edges", inv.cycloneDX(a))
	b.Relationships = nil
	reject("lost-spdx-edges", inv.spdx(b))

	// Disagreeing binary and header, replaced checksum, one intact JAR.
	native := metadataELF(t, `{"name":"build-suite","version":"4.0","type":"deb"}`, 0)
	binary.LittleEndian.PutUint16(native[18:20], uint16(elf.EM_X86_64))
	jar := javaFixtureArchive(t, "java-jar-basic", "sample.jar")
	jarHash := fmt.Sprintf("%x", sha256.Sum256(jar))
	evidence := renderImageEvidence(313, native, jar)
	doc, err = modelImage(t, layout, evidence.layers...)
	require(err)
	require(evidence.check(doc, "0D", jarHash))
	for _, name := range []string{"node_runtime_version_mismatch", "standalone_elf_digest_mismatch"} {
		changed := doc
		changed.Coverage.Issues = slices.DeleteFunc(slices.Clone(doc.Coverage.Issues), func(i model.Issue) bool { return i.Code == name })
		reject("missing-"+name, evidence.check(changed, "0D", jarHash))
	}

	entries, paths := renderImageSources(715, "111222")
	doc, err = modelImage(t, layout, ociTestLayer{entries: entries})
	require(err)
	urls, err := imageOrigins(doc, paths)
	require(err)
	a, b, err = modelExports(doc)
	require(err)
	require(checkImageOrigins(a, b, urls))
	doc.Origins[0].Occurrence, doc.Origins[1].Occurrence = doc.Origins[1].Occurrence, doc.Origins[0].Occurrence
	_, err = imageOrigins(doc, paths)
	reject("swapped-origins", err)
	doc.Origins[0].Occurrence, doc.Origins[1].Occurrence = doc.Origins[1].Occurrence, doc.Origins[0].Occurrence
	doc.Components[1].ID = doc.Components[0].ID
	_, err = imageOrigins(doc, paths)
	reject("duplicate-occurrence", err)
	// Swap complete origin annotations, preserving valid occurrence IDs
	// inside the comments, but attaching them to the wrong SPDX packages.
	var previous *string
	for i, pkg := range b.Packages {
		if !strings.Contains(pkg.Comment, "ravel:installedOrigin=") {
			continue
		}
		if previous != nil {
			*previous, b.Packages[i].Comment = pkg.Comment, *previous
			break
		}
		previous = &b.Packages[i].Comment
	}
	reject("misplaced-spdx-origin", checkImageOrigins(a, b, urls))
	// Losing a source-free occurrence must not pass as an empty origin list.
	entries, paths = renderImageSources(0, "000000")
	doc, err = modelImage(t, layout, ociTestLayer{entries: entries})
	require(err)
	urls, err = imageOrigins(doc, paths)
	require(err)
	a, b, err = modelExports(doc)
	require(err)
	require(checkImageOrigins(a, b, urls))
	reduced := a
	reduced.Components = a.Components[1:]
	reject("missing-cyclonedx-occurrence", checkImageOrigins(reduced, b, urls))
	for i, pkg := range b.Packages {
		if pkg.SPDXID != b.DocumentDescribes[0] {
			b.Packages = slices.Delete(b.Packages, i, i+1)
			break
		}
	}
	reject("missing-spdx-occurrence", checkImageOrigins(a, b, urls))
	current = "done"
}
