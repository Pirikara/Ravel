// Command replay materializes pinned public OCI images for manual image and dpkg checks.
// It never starts a container or executes content from an image.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

type sample struct {
	repo, platform, pin string
	database            *statusSample
}

// Independently measured final status bytes and dpkg-query installed counts.
// A nil expectation requires an absent database, never an empty success.
type statusSample struct {
	layer, installed int
	sha256           string
}

const dpkgProfile = "oci-dpkg-status-inventory-v1"

var samples = []sample{
	{"alpine", "linux/arm64/v8", "sha256:5dda816445facf5f7282dc7689a333278834c74265ba25db2e2eb90509e3a9dd", nil},
	{"busybox", "linux/amd64", "sha256:aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a", nil},
	{"debian", "linux/arm64/v8", "sha256:ce37a7687975666b0c8a9df65d81d466f03c8bc7296f4e1d36ecc5e4a592e0e7", &statusSample{0, 78, "ac7907fa55879e94ab8cc75b260e5bf26cc2f87ea7d6afeed6de4750e4bc9dff"}},
	{"debian", "linux/amd64", "sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea", &statusSample{0, 78, "6390ca83b0fc668284a4a42fda22ef80d251510cc49dde9c90c06de70e4b8b39"}},
	{"nginx", "linux/arm64/v8", "sha256:63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4", nil},
	{"caddy", "linux/arm64/v8", "sha256:9ee998103a2bc0d4392bbe9738b4069da1562d6920b3cd8088cfd098a8270120", nil},
	{"redis", "linux/arm64/v8", "sha256:52d1ea8a654b10f06af3ecda4e9dbcd035c7868b5c49ee7975de917f81de13db", nil},
	{"python", "linux/amd64", "sha256:2250ab58be81eeb3fc8bf1aed26c0cf3f3067a82646d2d769e032613e7432d7f", &statusSample{2, 97, "0f14d2428de138e1710fedf1b25055acc6afaec74f356d94d3b03541964bf040"}},
	{"ubuntu", "linux/amd64", "sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a", &statusSample{0, 92, "1a56451f0438b69c2709ac4f0849a579168cde99e1c971005aac239d21c37dd9"}},
}

func replay(s sample, cli, verifier string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	ref, err := name.NewDigest("docker.io/library/" + s.repo + "@" + s.pin)
	if err != nil {
		return err
	}
	img, err := remote.Image(ref, remote.WithContext(ctx), remote.WithAuth(authn.Anonymous), remote.WithJobs(1))
	if err != nil {
		return err
	}
	digest, err := img.Digest()
	if err != nil {
		return err
	}
	if digest.String() != s.pin {
		return fmt.Errorf("expected single manifest %s, received %s", s.pin, digest)
	}
	dir, err := os.MkdirTemp("", "ravel-identity-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "layout")
	dest, err := layout.Write(root, empty.Index)
	if err != nil {
		return err
	}
	if err := dest.AppendImage(img); err != nil {
		return err
	}
	doc := filepath.Join(dir, "image.json")
	scan := exec.CommandContext(ctx, cli, "scan", root, "--manager", "oci", "--platform", s.platform,
		"--no-cache", "--format", "ravel-json", "--output", doc)
	scan.Stderr = os.Stderr
	if err := scan.Run(); err != nil {
		return err
	}
	local, err := dest.Image(digest)
	if err != nil {
		return err
	}
	for _, profile := range []string{"oci-layout-identity-v1", "oci-tar-inventory-v1", "oci-final-filesystem-v1", dpkgProfile} {
		if err := compareReport(ctx, s, verifier, profile, root, doc, local); err != nil {
			return fmt.Errorf("%s: %w", profile, err)
		}
	}
	return nil
}

func compareReport(ctx context.Context, s sample, verifier, profile, root, doc string, local v1.Image) error {
	check := exec.CommandContext(ctx, verifier, "--profile", profile, "--input", root,
		"--platform", s.platform, "--manifest-digest", s.pin, "--sbom", doc)
	check.Stderr = os.Stderr
	data, err := check.Output()
	missing := profile == dpkgProfile && s.database == nil
	if err != nil && (!missing || check.ProcessState == nil || check.ProcessState.ExitCode() != 3) {
		return fmt.Errorf("verifier: %w: %s", err, data)
	}
	var report struct {
		Status, Profile string
		TarInventory    []inventory
		FinalFilesystem []fsEntry
		Counts          struct{ Layers, Members, Paths, Installed, Components, Edges int }
		DpkgStatus      *struct {
			Path, SHA256 string
			Layer        int
		}
		Diagnostics []struct{ Code string }
		Input       struct{ ManifestDigest, Platform string }
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return err
	}
	if report.Profile != profile || report.Input.ManifestDigest != s.pin || report.Input.Platform != s.platform {
		return fmt.Errorf("unexpected identity report for %s", s.pin)
	}
	if missing {
		if err == nil || report.Status != "unsupported" || report.DpkgStatus != nil ||
			len(report.Diagnostics) != 1 || report.Diagnostics[0].Code != "dpkg_missing" {
			return fmt.Errorf("expected a missing dpkg database on %s", s.pin)
		}
		fmt.Printf("- %s %s has no dpkg database. Skipped without awarding a pass for an empty inventory.\n", s.repo, s.platform)
		return nil
	}
	if report.Status != "verified" {
		return fmt.Errorf("unexpected status %s for %s", report.Status, s.pin)
	}
	if profile == dpkgProfile {
		db, expected := report.DpkgStatus, s.database
		if db == nil || db.Path != "/var/lib/dpkg/status" || db.Layer != expected.layer || db.SHA256 != expected.sha256 ||
			report.Counts.Installed != expected.installed || report.Counts.Components != expected.installed ||
			report.Counts.Edges != expected.installed {
			return fmt.Errorf("dpkg status or installed inventory differs on %s", s.pin)
		}
		fmt.Printf("- %s %s: SBOM matches the final dpkg database (%d records, including evidence and ownership).\n", s.repo, s.platform, expected.installed)
		return nil
	}
	if profile == "oci-layout-identity-v1" {
		return nil
	}
	if err := compareLayers(local, report.TarInventory); err != nil {
		return err
	}
	var members int
	for _, layer := range report.TarInventory {
		members += len(layer.Members)
	}
	if report.Counts.Layers != len(report.TarInventory) || report.Counts.Members != members {
		return fmt.Errorf("inconsistent report counts")
	}
	if profile == "oci-final-filesystem-v1" {
		if report.Counts.Paths != len(report.FinalFilesystem) {
			return fmt.Errorf("inconsistent filesystem count")
		}
		if err := compareFilesystem(local, report.FinalFilesystem); err != nil {
			return err
		}
		fmt.Printf("- %s %s: final filesystem inventory matched (%d paths).\n", s.repo, s.platform, report.Counts.Paths)
		return nil
	}
	fmt.Printf("- %s %s: input identity and tar inventory matched (%d layers, %d entries).\n", s.repo, s.platform, len(report.TarInventory), members)
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: replay RAVEL VERIFIER")
		os.Exit(2)
	}
	for _, s := range samples {
		if err := replay(s, os.Args[1], os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, s.repo, s.platform, err)
			os.Exit(1)
		}
	}
}
