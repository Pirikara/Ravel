package dpkg

import (
	"strings"
	"testing"
)

func TestStatusSelectionFlagAndState(t *testing.T) {
	const record = "Package: alpha\nVersion: 1.0\nArchitecture: amd64\nStatus: "
	for _, selection := range strings.Fields("unknown install hold deinstall purge") {
		for _, flag := range []string{"ok", "reinstreq"} {
			for _, state := range strings.Fields("not-installed config-files half-installed unpacked half-configured triggers-awaited triggers-pending installed") {
				status := selection + " " + flag + " " + state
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
