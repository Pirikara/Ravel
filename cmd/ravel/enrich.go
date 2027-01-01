package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/enrich"
)

func runEnrich(args []string) int {
	input := ""
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		input, args = args[0], args[1:]
	}
	fs := newCommandFlags("enrich")
	ecosystem := fs.String("ecosystem", "rubygems", "registry "+"`ECOSYSTEM`"+" ("+strings.ReplaceAll(enrich.Ecosystems, "|", ", ")+")")
	includeTools := fs.Bool("include-tools", false, "look up pinned tool repositories in the selected registry")
	registry := fs.String("registry", "", "override the registry API origin with an HTTPS `URL`")
	maxRequests := fs.Int("max-requests", 1000, "limit registry metadata lookups to `N` requests")
	format := fs.String("format", "ravel-json", sbomFormatHelp)
	output := fs.String("output", "-", "write to `FILE` (use - for stdout)")
	reportPath := fs.String("report", "", "write the coverage report to `FILE`")
	strict := fs.Bool("strict", false, "fail on coverage issues")
	document := documentFlags(fs, "enrich")
	readNetwork := document.networkFlags(fs)
	if err := fs.Parse(args); err != nil {
		return commandFlagExit(fs, err)
	}
	if input == "" && fs.NArg() == 1 {
		input = fs.Arg(0)
	} else if fs.NArg() != 0 {
		printUsage(fs.Name())
		return 2
	}
	network, err := readNetwork()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	if input == "" || !network.allowed || *reportPath == "-" || *reportPath != "" && samePath(*reportPath, *output) || *format != "ravel-json" && *format != "cyclonedx-json" && *format != "spdx-json" || *maxRequests < 1 || *maxRequests > 10000 {
		printUsage(fs.Name())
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
