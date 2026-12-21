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
	ecosystem := fs.String("ecosystem", "rubygems", enrich.Ecosystems)
	includeTools := fs.Bool("include-tools", false, "look up pinned tool repositories in the selected registry")
	registry := fs.String("registry", "", "registry API origin")
	maxRequests := fs.Int("max-requests", 1000, "maximum registry metadata requests")
	format := fs.String("format", "ravel-json", "output format")
	output := fs.String("output", "-", "output file or -")
	reportPath := fs.String("report", "", "coverage report path")
	strict := fs.Bool("strict", false, "fail on coverage issues")
	document := documentFlags(fs, "enrich")
	readNetwork := document.networkFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if input == "" && fs.NArg() == 1 {
		input = fs.Arg(0)
	} else if fs.NArg() != 0 {
		usage()
		return 2
	}
	network, err := readNetwork()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	if input == "" || !network.allowed || *reportPath == "-" || *reportPath != "" && samePath(*reportPath, *output) || *format != "ravel-json" && *format != "cyclonedx-json" && *format != "spdx-json" || *maxRequests < 1 || *maxRequests > 10000 {
		usage()
		return 2
	}
	if err := document.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	doc, err := readRavelDocument(input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	if samePath(*output, input) || *reportPath != "" && samePath(*reportPath, input) || overwritesSource(&doc, *output, *reportPath) {
		fmt.Fprintln(os.Stderr, "ravel: enrich output cannot overwrite an input or scanned source")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	options := enrich.Options{IncludeTools: *includeTools, RegistryURL: *registry, MaxRequests: *maxRequests}
	doc, err = enrich.Repositories(ctx, doc, *ecosystem, options)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	return writeScanResultWithProgress(doc, *format, *output, *reportPath, *strict, true, *document)
}
