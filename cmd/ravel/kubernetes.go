package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Pirikara/Ravel/internal/collectors/kubernetes"
	"github.com/Pirikara/Ravel/internal/collectors/oci"
)

func runScanKubernetes(path, platform, network, format, output, report string, strict, recursive, noCache, progress bool, cacheDir string, document documentOptions) int {
	if network != "allow" {
		fmt.Fprintln(os.Stderr, "ravel: Kubernetes image scans require --network allow")
		return 2
	}
	if platform == "" {
		fmt.Fprintln(os.Stderr, "ravel: Kubernetes image scans require an explicit --platform os/architecture[/variant]")
		return 2
	}
	if format != "cyclonedx-json" && format != "spdx-json" && format != "ravel-json" {
		fmt.Fprintln(os.Stderr, "ravel: unsupported format")
		return 2
	}
	if report == "-" || report != "" && samePath(output, report) || samePath(output, path) || report != "" && samePath(report, path) {
		fmt.Fprintln(os.Stderr, "ravel: output and report must be distinct from manifest inputs")
		return 2
	}
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		for _, target := range []string{output, report} {
			if target == "" || target == "-" {
				continue
			}
			parent, err := filepath.Abs(filepath.Dir(target))
			if err != nil {
				fmt.Fprintln(os.Stderr, "ravel:", err)
				return 2
			}
			for {
				if samePath(parent, path) {
					fmt.Fprintln(os.Stderr, "ravel: output and report must be outside the manifest directory")
					return 2
				}
				next := filepath.Dir(parent)
				if next == parent {
					break
				}
				parent = next
			}
		}
	}
	plan, err := kubernetes.Read(path, recursive, document.MetadataFile, document.javaDB)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	for _, source := range append(plan.Sources, document.MetadataFile) {
		if samePath(source, output) || report != "" && samePath(source, report) {
			fmt.Fprintln(os.Stderr, "ravel: output and report cannot overwrite an input")
			return 2
		}
	}
	doc, err := kubernetes.CollectWithAnalyzer(plan, platform, imageAnalysisCache(cacheDir, noCache), oci.Analyzer{Java: document.javaIndex})
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	return writeScanResultWithProgress(doc, format, output, report, strict, progress, document)
}
