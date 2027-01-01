package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/Pirikara/Ravel/internal/quality"
)

func runValidate(args []string) int {
	input := ""
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		input, args = args[0], args[1:]
	}
	fs := newCommandFlags("validate")
	profile := fs.String("profile", quality.Profile, "document quality profile")
	format := fs.String("format", "text", "text or json")
	output := fs.String("output", "-", "validation report file or -")
	if err := fs.Parse(args); err != nil {
		return commandFlagExit(fs, err)
	}
	if input == "" && fs.NArg() == 1 {
		input = fs.Arg(0)
	} else if fs.NArg() != 0 {
		printUsage(fs.Name())
		return 2
	}
	if input == "" || (*format != "text" && *format != "json") || *profile != quality.Profile || samePath(input, *output) {
		fmt.Fprintln(os.Stderr, "ravel: validate requires an input, supported profile, and distinct report output")
		return 2
	}
	f, err := os.Open(input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > quality.MaxBytes {
		fmt.Fprintln(os.Stderr, "ravel: validation input must be a regular file up to 64 MiB")
		return 1
	}
	data, err := io.ReadAll(io.LimitReader(f, quality.MaxBytes+1))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	result, err := quality.Evaluate(data, *profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	var out []byte
	if *format == "json" {
		out, err = json.MarshalIndent(result, "", "  ")
	} else {
		state := "PASS"
		if !result.Passed {
			state = "FAIL"
		}
		out = []byte(fmt.Sprintf("%s %s (%s): %d errors, %d warnings\n", state, result.Profile, result.Format, result.Errors, result.Warnings))
		for _, v := range result.Findings {
			out = append(out, []byte(fmt.Sprintf("%s %s %s: %s\n", v.Level, v.Code, v.Path, v.Message))...)
		}
		if result.Truncated > 0 {
			out = append(out, []byte(fmt.Sprintf("%d additional findings omitted; all are included in counts\n", result.Truncated))...)
		}
		out = append(out, []byte("This checks document quality, not inventory completeness or artifact authenticity.\n")...)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	if err := write(*output, append(out, '\n')); err != nil {
		fmt.Fprintln(os.Stderr, "ravel:", err)
		return 1
	}
	if !result.Passed {
		return 3
	}
	return 0
}
