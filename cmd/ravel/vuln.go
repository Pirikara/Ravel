package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/vuln"
)

func runVuln(args []string) int {
	target := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	fs := newCommandFlags("vuln")
	input := fs.String("input", "", "read a saved Ravel inventory from `FILE`")
	network := fs.String("network", "allow", "refresh advisories online; use deny for cached data (snapshot replay is offline)")
	const defaultSources = "repository,cve,osv,rpm-updateinfo"
	sources := fs.String("sources", defaultSources, "comma-separated repository, cve, osv and rpm-updateinfo advisory sources")
	cves := fs.String("cve-list", "", "local CVE List V5 directory, official ZIP, or CVE record")
	cache := fs.String("cache-dir", "", "advisory cache directory")
	snapshot := fs.String("snapshot", "", "replay a saved advisory snapshot `FILE`")
	save := fs.String("save-snapshot", "", "write a replayable advisory snapshot to `FILE`")
	format := fs.String("format", "text", "text or json")
	output := fs.String("output", "-", "report destination")
	fail := fs.String("fail-on", "", "exit 4 on affected packages at or above this severity")
	strict := fs.Bool("strict", false, "exit 3 for partial coverage")
	platform := fs.String("platform", "", "platform for an image scan")
	ref := fs.String("git-ref", "", "revision for a remote Git repository")
	if err := fs.Parse(args); err != nil {
		return commandFlagExit(fs, err)
	}
	if *snapshot != "" {
		explicitNetwork := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "network" {
				explicitNetwork = true
			}
		})
		if !explicitNetwork {
			*network = "deny"
		}
	}
	if target == "" && fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		printUsage(fs.Name())
		return 2
	}
	opts := vuln.Options{CVEList: *cves, CacheDir: *cache, Network: *network == "allow"}
	for _, s := range strings.Split(*sources, ",") {
		switch s {
		case "repository":
			opts.Repository = true
		case "cve":
			opts.CVE = true
		case "rpm-updateinfo":
			opts.RPM = true
		case "osv":
			opts.OSV = true
		default:
			fmt.Fprintln(os.Stderr, "ravel: unsupported advisory source", s)
			return 2
		}
	}
	var invalid string
	switch {
	case (target == "") == (*input == ""):
		invalid = "supply one scan target or --input with a saved Ravel inventory"
	case *network != "allow" && *network != "deny":
		invalid = "--network accepts allow or deny"
	case *format != "json" && *format != "text":
		invalid = "--format accepts text or json"
	case *fail != "" && !vuln.ValidSeverity(*fail):
		invalid = "--fail-on accepts low, medium, high, or critical"
	case *output == "" || *save == "-" || (*save != "" && samePath(*save, *output)):
		invalid = "use separate destinations for the report and snapshot"
	case *cves != "" && !opts.CVE:
		invalid = "--cve-list requires the cve source"
	case *input != "" && (*ref != "" || *platform != ""):
		invalid = "--git-ref and --platform apply only to direct scans"
	}
	if invalid != "" {
		fmt.Fprintln(os.Stderr, "ravel:", invalid)
		return 2
	}
	if *snapshot != "" && (opts.Network || *cves != "" || *save != "" || *sources != defaultSources && *sources != "repository,cve" && *sources != "repository,cve,osv") {
		fmt.Fprintln(os.Stderr, "ravel: --snapshot replays its recorded sources offline")
		return 2
	}
	protected := []string{target, *input, *snapshot, *cves}
	collides := func(paths []string) bool {
		for _, p := range paths {
			if p != "" && (samePath(p, *output) || *save != "" && samePath(p, *save)) {
				return true
			}
		}
		return false
	}
	if collides(protected) || inCVEDirectory(*cves, *output) || inCVEDirectory(*cves, *save) {
		fmt.Fprintln(os.Stderr, "ravel: report or snapshot would overwrite an input")
		return 2
	}
	var doc model.Document
	var err error
	if *input != "" {
		doc, err = readRavelDocument(*input)
	} else {
		scanArgs := []string{target, "--format", "ravel-json", "--output", *output}
		info, statErr := os.Stat(target)
		if *ref != "" {
			scanArgs = append(scanArgs, "--git-ref", *ref, "--network", *network, "--all", "--recursive")
		} else if statErr == nil && info.IsDir() {
			if _, e := os.Stat(filepath.Join(target, "oci-layout")); errors.Is(e, os.ErrNotExist) {
				scanArgs = append(scanArgs, "--all", "--recursive")
			}
		} else if errors.Is(statErr, os.ErrNotExist) && looksLikeImageReference(target) {
			scanArgs = append(scanArgs, "--network", *network)
		}
		if *platform != "" {
			scanArgs = append(scanArgs, "--platform", *platform)
		}
		if code := scanDocument(scanArgs, false, &doc); code != 0 {
			return code
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	if doc.Coverage.Manager != "aws" {
		for _, c := range doc.Components {
			for _, e := range c.Evidence {
				protected = append(protected, e.InputPath)
			}
		}
	}
	if collides(protected) || overwritesSource(&doc, *output, *save) {
		fmt.Fprintln(os.Stderr, "ravel: report or snapshot would overwrite scanned evidence")
		return 2
	}
	var s vuln.Snapshot
	if *snapshot != "" {
		var b []byte
		b, err = os.ReadFile(*snapshot)
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		s, err = vuln.Collect(ctx, doc, opts)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	report, assessErr := vuln.Evaluate(doc, s)
	if assessErr != nil && report.InventoryDigest == "" {
		fmt.Fprintln(os.Stderr, "ravel:", assessErr)
		return 1
	}
	if *save != "" {
		if err = vuln.SaveSnapshot(*save, s); err != nil {
			fmt.Fprintln(os.Stderr, "ravel:", err)
			return 1
		}
	}
	var b []byte
	report.ThresholdMet = report.Fails(*fail)
	if *format == "json" {
		b, err = json.MarshalIndent(report, "", "  ")
		b = append(b, '\n')
	} else {
		b = []byte(vuln.Text(report))
	}
	if err == nil {
		if *output == "-" {
			err = write(*output, b)
		} else {
			err = vuln.WriteReport(*output, b)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	if assessErr != nil {
		fmt.Fprintln(os.Stderr, "ravel:", assessErr)
		return 1
	}
	if len(report.RefreshFailures) > 0 {
		fmt.Fprintln(os.Stderr, "ravel: advisory refresh incomplete; see refresh failures in the report")
		return 3
	}
	if *strict && report.Partial {
		return 3
	}
	if report.ThresholdMet {
		return 4
	}
	return 0
}

// A report named like a record inside the input tree would change the corpus.
func inCVEDirectory(source, destination string) bool {
	if source == "" || !vuln.IsCVERecordFile(filepath.Base(destination)) {
		return false
	}
	info, err := os.Stat(source)
	if err != nil || !info.IsDir() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(filepath.Dir(destination))
	if err != nil {
		return false
	}
	base, err := filepath.EvalSymlinks(source)
	if err != nil {
		return false
	}
	base, err = filepath.Abs(base)
	if err != nil {
		return false
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(base, resolved)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}
