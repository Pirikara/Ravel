// Command replay materializes pinned public OCI images for manual identity and tar checks.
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

type sample struct{ repo, platform, pin string }

var samples = []sample{
	{"alpine", "linux/arm64/v8", "sha256:5dda816445facf5f7282dc7689a333278834c74265ba25db2e2eb90509e3a9dd"},
	{"busybox", "linux/amd64", "sha256:aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a"},
	{"debian", "linux/arm64/v8", "sha256:ce37a7687975666b0c8a9df65d81d466f03c8bc7296f4e1d36ecc5e4a592e0e7"},
	{"debian", "linux/amd64", "sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea"},
	{"nginx", "linux/arm64/v8", "sha256:63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4"},
	{"caddy", "linux/arm64/v8", "sha256:9ee998103a2bc0d4392bbe9738b4069da1562d6920b3cd8088cfd098a8270120"},
	{"redis", "linux/arm64/v8", "sha256:52d1ea8a654b10f06af3ecda4e9dbcd035c7868b5c49ee7975de917f81de13db"},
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
	for _, profile := range []string{"oci-layout-identity-v1", "oci-tar-inventory-v1", "oci-final-filesystem-v1"} {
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
	if err != nil {
		return fmt.Errorf("verifier: %w: %s", err, data)
	}
	var report struct {
		Status, Profile string
		TarInventory    []inventory
		FinalFilesystem []fsEntry
		Counts          struct{ Layers, Members, Paths int }
		Input           struct{ ManifestDigest, Platform string }
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return err
	}
	if report.Profile != profile || report.Status != "verified" || report.Input.ManifestDigest != s.pin || report.Input.Platform != s.platform {
		return fmt.Errorf("unexpected identity report for %s", s.pin)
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
		fmt.Printf("- %s %s の最終ファイル構成が一致（%d パス）\n", s.repo, s.platform, report.Counts.Paths)
		return nil
	}
	fmt.Printf("- %s %s の入力同一性と tar 目録が一致（%d 層、%d 件）\n", s.repo, s.platform, len(report.TarInventory), members)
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
