package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/awsinventory"
)

func runAWS(args []string) int {
	fs := newCommandFlags("aws")
	var region string
	fs.Func("region", "limit the scan to one AWS `REGION` (default: all enabled regions)", func(value string) error {
		if value == "" {
			return errors.New("expected a region name")
		}
		region = value
		return nil
	})
	profile := fs.String("profile", "", "AWS shared configuration profile")
	services := fs.String("services", "ecs,eks,lambda,ec2", "comma-separated AWS services")
	format := fs.String("format", "cyclonedx-json", sbomFormatHelp)
	output := fs.String("output", "-", "write to `FILE` (use - for stdout)")
	report := fs.String("report", "", "write the coverage report to `FILE`")
	strict := fs.Bool("strict", false, "exit 3 for partial coverage")
	cache := fs.String("cache-dir", "", "image analysis cache")
	noCache := fs.Bool("no-cache", false, "disable the image analysis cache")
	document := documentFlags(fs, "scan")
	readNetwork := document.networkFlags(fs)
	if err := fs.Parse(args); err != nil {
		return commandFlagExit(fs, err)
	}
	network, err := readNetwork()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 2
	}
	if fs.NArg() != 0 || !network.allowed || *report == "-" || *report != "" && samePath(*output, *report) || *format != "ravel-json" && *format != "cyclonedx-json" && *format != "spdx-json" {
		printUsage(fs.Name())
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
	return writeScanResultContext(ctx, doc, *format, *output, *report, *strict, true, *document)
}
