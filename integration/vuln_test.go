package integration_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Pirikara/Ravel/internal/vuln"
)

func TestVulnScanLocalCorpusAndReplayCLI(t *testing.T) {
	dir := t.TempDir()
	corpus := filepath.Join(dir, "records")
	if err := os.Mkdir(corpus, 0700); err != nil {
		t.Fatal(err)
	}
	cve := filepath.Join(corpus, "CVE-2099-12345.json")
	record := []byte(`{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2099-12345","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"collectionURL":"https://registry.npmjs.org","packageName":"is-number","versions":[{"version":"7.0.0","status":"affected"}]}]}}}`)
	if err := os.WriteFile(cve, record, 0600); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join("..", "testdata", "fixtures", "npm-generated-12", "package-lock.json")
	snap := filepath.Join(dir, "snapshot.json")
	sbom := filepath.Join(dir, "sbom.json")
	if out, err := exec.Command(executable, "scan", lock, "--format", "ravel-json", "--output", sbom).CombinedOutput(); err != nil {
		t.Fatalf("scan: %v %s", err, out)
	}
	out, err := exec.Command(executable, "vuln", lock, "--sources", "cve", "--cve-list", corpus, "--cache-dir", dir, "--save-snapshot", snap, "--format", "json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var report vuln.Report
	if err := json.Unmarshal(out, &report); err != nil || len(report.Findings) != 1 || report.Findings[0].Name != "is-number" || report.Findings[0].Status != "affected" {
		t.Fatalf("%v %s", err, out)
	}
	replay, err := exec.Command(executable, "vuln", "--input", sbom, "--snapshot", snap, "--format", "json").Output()
	if err != nil || !bytes.Equal(replay, out) {
		t.Fatalf("saved SBOM replay changed: %v %s", err, replay)
	}
	_, err = exec.Command(executable, "vuln", lock, "--sources", "cve", "--cve-list", corpus, "--output", cve).Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("expected usage error for a report inside the CVE corpus: %v", err)
	}
	data, err := os.ReadFile(cve)
	if err != nil || !bytes.Equal(data, record) {
		t.Fatalf("CVE input was modified: %v", err)
	}
}
