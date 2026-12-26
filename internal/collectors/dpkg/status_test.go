package dpkg

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestStatusSelectionFlagAndState(t *testing.T) {
	const record = "Package: alpha\nVersion: 1.0\nArchitecture: amd64\nStatus: "
	for _, selection := range strings.Fields("unknown install hold deinstall purge") {
		for _, flag := range []string{"ok", "reinstreq"} {
			for _, state := range strings.Fields("not-installed config-files half-installed unpacked half-configured triggers-awaited triggers-pending installed") {
				status := selection + " " + flag + " " + state
				if strings.HasPrefix(state, "triggers-") {
					if _, err := CollectBytes([]byte(record+status), "status", "example"); err == nil {
						t.Fatalf("accepted missing %s for %s", state, status)
					}
					status += "\n" + state + ": libpeer"
				}
				doc, err := CollectBytes([]byte(record+status), "status", "example")
				if err != nil {
					t.Fatalf("%q: %v", status, err)
				}
				want := 0
				if state == "installed" {
					want = 1
				}
				if len(doc.Components) != want || len(doc.Edges) != want || want == 1 && doc.Edges[0].Kind != "installed" {
					t.Fatalf("%q: %v", status, doc)
				}
				unhealthy := false
				for _, issue := range doc.Coverage.Issues {
					if issue.Code == "dpkg_package_unhealthy" {
						unhealthy = true
					}
				}
				if unhealthy != (want == 1 && flag == "reinstreq") {
					t.Fatalf("%q: %v", status, doc.Coverage.Issues)
				}
			}
		}
	}
}

func TestStatusFieldBoundaries(t *testing.T) {
	const record = "Package: alpha\nVersion: 1.0\nArchitecture: amd64\nStatus: install ok installed\n"
	for _, invalid := range []struct{ original, replacement string }{
		{"1.0", "2147483648:1"},
		{"1.0", "1.2.3:4"},
		{"1.0", "1.0-"},
		{"1.0", "-1"},
		{"1.0", "1:-1"},
		{"1.0", "1.0-1:1"},
		{"1.0", "1:"},
		{"1.0", ":1"},
		{"alpha", "alpha\n continued"},
		{"1.0", "1.0\n\tcontinued"},
		{"amd64", "amd64\n continued"},
		{"install ok", "install\u00a0ok"},
		{"installed", "installed\u00a0"},
		{"Status: ", "Status:\u00a0"},
		{"Package:", "-X: ignored\nPackage:"},
		{"Package:", "#X: ignored\nPackage:"},
		{"Package:", "X Test: ignored\nPackage:"},
		{"Package:", "X\tTest: ignored\nPackage:"},
		{"Package:", "X\u00a0Test: ignored\nPackage:"},
	} {
		input := strings.Replace(record, invalid.original, invalid.replacement, 1)
		if _, err := CollectBytes([]byte(input), "status", "example"); err == nil {
			t.Errorf("accepted malformed field in %q", input)
		}
	}
	const notes = "X-Other: label\n Package: continued\n\tmore text\nDescription: détail\n suite\n"
	doc, err := CollectBytes([]byte(notes+record), "status", "example")
	if err != nil || len(doc.Components) != 1 || doc.Components[0].Name != "alpha" {
		t.Fatalf("valid continuation: %v, %v", doc.Components, err)
	}
}

func TestSingleStatusDigest(t *testing.T) {
	for _, state := range []string{"installed", "config-files"} {
		raw := []byte("Package: liba\nArchitecture: amd64\nVersion: 1:2:3\nStatus: install ok " + state)
		doc, err := CollectBytes(raw, "status", "example")
		if err != nil || len(doc.InputSnapshots) != 1 || doc.InputSnapshots[0].Kind != "dpkg-status-file" ||
			doc.InputSnapshots[0].Path != "status" || doc.InputSnapshots[0].Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) {
			t.Fatalf("%s: snapshots=%v err=%v", state, doc.InputSnapshots, err)
		}
	}
}

func TestVersionWarningsPreserveInventory(t *testing.T) {
	for _, version := range []string{"v1", "1_2", "--1", "1:--1"} {
		raw := []byte("Package: liba\nArchitecture: amd64\nVersion: " + version + "\nStatus: install ok installed")
		doc, err := CollectBytes(raw, "status", "example")
		if err != nil || len(doc.Components) != 1 || doc.Components[0].Version != version {
			t.Fatalf("%s: %v, %v", version, doc.Components, err)
		}
		if _, ok := CompareVersions(version, "1"); ok {
			t.Errorf("unexpected comparison for %q", version)
		}
	}
}
