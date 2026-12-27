package yarn

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestBerryInputSnapshotWithoutPackages(t *testing.T) {
	file := filepath.Join(t.TempDir(), "yarn.lock")
	lock := []byte("__metadata:\n  version: 10\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  linkType: soft\n")
	if err := os.WriteFile(file, lock, 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := Collect(file, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 0 || len(doc.InputSnapshots) != 1 {
		t.Fatalf("components=%v snapshots=%v", doc.Components, doc.InputSnapshots)
	}
	s := doc.InputSnapshots[0]
	if s.Kind != "yarn-lock-file" || s.Path != file || s.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(lock)) {
		t.Fatalf("snapshot: %+v", s)
	}
}
