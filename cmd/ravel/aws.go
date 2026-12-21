package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/awsinventory"
)

func runAWS(args []string) int {
	fs := flag.NewFlagSet("aws", flag.ContinueOnError)
	var region string
	fs.Func("region", "limit the scan to one AWS region (default: all enabled regions)", func(value string) error {
		if value == "" {
			return errors.New("expected a region name")
		}
		region = value
		return nil
	})
	profile := fs.String("profile", "", "AWS shared configuration profile")
	services := fs.String("services", "ecs,eks,lambda,ec2", "comma-separated AWS services")
	network := fs.String("network", "deny", "allow cloud and registry requests")
	format := fs.String("format", "cyclonedx-json", "cyclonedx-json, spdx-json or ravel-json")
	output := fs.String("output", "-", "output file or -")
	report := fs.String("report", "", "coverage report file")
	strict := fs.Bool("strict", false, "exit 3 for partial coverage")
	cache := fs.String("cache-dir", "", "image analysis cache")
	noCache := fs.Bool("no-cache", false, "disable the image analysis cache")
	document := documentFlags(fs, "scan")
	validateEnrichment := document.enrichmentFlags(fs, network)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *network != "allow" || *report == "-" || *report != "" && samePath(*output, *report) || *format != "ravel-json" && *format != "cyclonedx-json" && *format != "spdx-json" {
		fmt.Fprintln(os.Stderr, "usage: ravel aws --network allow [--enrich [--max-requests N]] [--region REGION] [--profile PROFILE] [--services ecs,eks,lambda,ec2] [--format FORMAT] [--output FILE] [--report FILE] [--strict]")
		return 2
	}
	if err := validateEnrichment(); err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	if err := document.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	opts := awsinventory.Options{Region: region, Profile: *profile, Services: strings.Split(*services, ","), Cache: imageAnalysisCache(*cache, *noCache)}
	if err := awsinventory.Validate(opts); err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	doc, err := awsinventory.Collect(ctx, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	return writeScanResultWithProgress(doc, *format, *output, *report, *strict, true, *document)
}
