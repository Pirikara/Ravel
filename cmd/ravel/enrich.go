package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Pirikara/Ravel/internal/enrich"
)

func runEnrich(args []string) int {
	input := ""
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		input, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("enrich", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	network := fs.String("network", "deny", "allow registry metadata requests")
	ecosystem := fs.String("ecosystem", "rubygems", "rubygems, npm, or pypi")
	includeTools := fs.Bool("include-tools", false, "look up pinned tool repositories in the selected registry")
	registry := fs.String("registry", "", "registry API origin")
	maxRequests := fs.Int("max-requests", 1000, "maximum registry metadata requests")
	format := fs.String("format", "ravel-json", "output format")
	output := fs.String("output", "-", "output file or -")
	reportPath := fs.String("report", "", "coverage report path")
	strict := fs.Bool("strict", false, "fail on coverage issues")
	document := documentFlags(fs, "enrich")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if input == "" && fs.NArg() == 1 {
		input = fs.Arg(0)
	} else if fs.NArg() != 0 {
		usage()
		return 2
	}
	if input == "" || *network != "allow" || *ecosystem != "rubygems" && *ecosystem != "npm" && *ecosystem != "pypi" || *reportPath == "-" || *reportPath != "" && samePath(*reportPath, *output) || *format != "ravel-json" && *format != "cyclonedx-json" && *format != "spdx-json" || *maxRequests < 1 || *maxRequests > 10000 {
		usage()
		return 2
	}
	if err := document.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	if *registry == "" {
		if *ecosystem == "npm" {
			*registry = "https://registry.npmjs.org"
		} else if *ecosystem == "pypi" {
			*registry = "https://pypi.org"
		} else {
			*registry = "https://rubygems.org"
		}
	}
	doc, err := readRavelDocument(input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	protected := append([]string{input, doc.Source}, doc.Sources...)
	for _, source := range protected {
		if source != "" && (samePath(*output, source) || *reportPath != "" && samePath(*reportPath, source)) {
			fmt.Fprintln(os.Stderr, "ravel: enrich output cannot overwrite an input or scanned source")
			return 2
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	options := enrich.Options{IncludeTools: *includeTools, RegistryURL: *registry, MaxRequests: *maxRequests}
	if *ecosystem == "npm" {
		doc, err = enrich.NPM(ctx, doc, options)
	} else if *ecosystem == "pypi" {
		doc, err = enrich.PyPI(ctx, doc, options)
	} else {
		doc, err = enrich.RubyGems(ctx, doc, options)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	return writeScanResultWithProgress(doc, *format, *output, *reportPath, *strict, true, *document)
}
