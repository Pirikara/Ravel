package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	rootUsage      = "ravel <command> [options]"
	sbomFormatHelp = "SBOM output `FORMAT`: cyclonedx-json, spdx-json, or ravel-json"
)

type commandHelp struct {
	name     string
	summary  string
	usage    []string
	examples []string
}

var helpGroups = []struct {
	title    string
	commands []commandHelp
}{
	{"Create and combine SBOMs", []commandHelp{
		{"scan", "Build an SBOM from a local path, image, or Git repository.",
			[]string{"[PATH|IMAGE|GIT_URL] [options]"},
			[]string{"ravel scan . --all --recursive", "ravel scan alpine:3.23 --output image.cdx.json"}},
		{"aws", "Build an SBOM from workloads in an AWS account.",
			[]string{"--allow-network [options]"},
			[]string{"ravel aws --allow-network --services ecs --region ap-northeast-1"}},
		{"merge", "Combine multiple Ravel inventories into one SBOM.",
			[]string{"[options] INPUT.ravel.json INPUT.ravel.json..."},
			[]string{"ravel merge --output merged.cdx.json app.ravel.json image.ravel.json"}},
		{"enrich", "Look up upstream repositories using registry metadata.",
			[]string{"INPUT.ravel.json --allow-network [options]"},
			[]string{"ravel enrich app.ravel.json --allow-network --ecosystem all"}},
	}},
	{"Explore and compare", []commandHelp{
		{"explain", "Show a package's evidence and dependency relationships.",
			[]string{"PACKAGE --input FILE [options]"},
			[]string{"ravel explain lodash --input app.ravel.json"}},
		{"graph", "Render a dependency graph as HTML, DOT, or text.",
			[]string{"--input FILE [options]"},
			[]string{"ravel graph --input app.ravel.json --output dependencies.html"}},
		{"diff", "Compare inventories, Git revisions, or a pull request.",
			[]string{"BEFORE.ravel.json AFTER.ravel.json [options]", "BASE...HEAD [options]", "PR_URL [options]", "--pr NUMBER [options]"},
			[]string{"ravel diff before.ravel.json after.ravel.json", "ravel diff main...HEAD --format json"}},
	}},
	{"Check and validate", []commandHelp{
		{"vuln", "Match dependencies against vulnerability advisories.",
			[]string{"PATH|IMAGE|GIT_URL [options]", "--input FILE [options]"},
			[]string{"ravel vuln --input app.ravel.json", "ravel vuln alpine:3.23 --platform linux/amd64"}},
		{"vex", "Match OpenVEX statements to a Ravel inventory.",
			[]string{"--input FILE --vex FILE [options]"},
			[]string{"ravel vex --input app.ravel.json --vex supplier.openvex.json"}},
		{"validate", "Check the quality of a Ravel, CycloneDX, or SPDX SBOM.",
			[]string{"INPUT [options]"},
			[]string{"ravel validate app.cdx.json"}},
	}},
	{"Installation", []commandHelp{
		{"version", "Show the installed version.",
			[]string{""},
			nil},
		{"update", "Check for or install a newer release.",
			[]string{"[options]"},
			[]string{"ravel update --check"}},
	}},
}

func helpFor(name string) commandHelp {
	for _, group := range helpGroups {
		for _, command := range group.commands {
			if command.name == name {
				return command
			}
		}
	}
	return commandHelp{name: name, usage: []string{"[options]"}}
}

func (c commandHelp) syntax(args string) string {
	if args == "" {
		return "ravel " + c.name
	}
	return "ravel " + c.name + " " + args
}

func isHelpFlag(arg string) bool {
	return arg == "-h" || arg == "-help" || arg == "--help"
}

func newCommandFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	// Parse prints diagnostics to stderr. commandFlagExit handles usage and help
	// after distinguishing a syntax error from an explicit help request.
	fs.Usage = func() {}
	return fs
}

func commandFlagExit(fs *flag.FlagSet, err error) int {
	if err == flag.ErrHelp {
		printCommandHelp(fs.Name(), fs)
		return 0
	}
	printUsage(fs.Name())
	return 2
}

func printUsage(name string) {
	if name == "" {
		fmt.Fprintln(os.Stderr, "usage:", rootUsage)
		fmt.Fprintln(os.Stderr, "Run 'ravel --help' to see available commands.")
		return
	}
	command := helpFor(name)
	for i, args := range command.usage {
		prefix := "       "
		if i == 0 {
			prefix = "usage: "
		}
		fmt.Fprintln(os.Stderr, prefix+command.syntax(args))
	}
	fmt.Fprintf(os.Stderr, "Run 'ravel %s --help' for details.\n", name)
}

func printRootHelp(out *os.File) {
	h := newHelpWriter(out)
	defer h.restoreTerminal()
	fmt.Fprintln(out, h.style("1;36", "Ravel"))
	fmt.Fprintln(out, "Build and inspect software bills of materials (SBOMs).")
	h.heading("Usage")
	fmt.Fprintln(out, "  "+rootUsage)
	fmt.Fprintln(out, "  ravel help [command]")
	for _, group := range helpGroups {
		h.heading(group.title)
		for _, command := range group.commands {
			h.row(command.name, command.summary, 10)
		}
	}
	h.heading("Examples")
	fmt.Fprintln(out, "  ravel scan . --all --recursive")
	fmt.Fprintln(out, "  ravel diff main...HEAD")
	fmt.Fprintln(out, "\nRun 'ravel <command> --help' for options and examples.")
}

func printCommandHelp(name string, fs *flag.FlagSet) {
	h := newHelpWriter(os.Stdout)
	defer h.restoreTerminal()
	command := helpFor(name)
	fmt.Fprintln(h.out, h.style("1;36", "ravel "+name))
	fmt.Fprintln(h.out, command.summary)
	h.heading("Usage")
	for _, args := range command.usage {
		fmt.Fprintln(h.out, "  "+command.syntax(args))
	}
	if len(command.examples) > 0 {
		h.heading("Examples")
		for _, example := range command.examples {
			fmt.Fprintln(h.out, "  "+example)
		}
	}
	if fs == nil {
		return
	}

	type option struct{ label, description string }
	options := []option{{"-h, --help", "Show help for this command."}}
	width := len(options[0].label)
	fs.VisitAll(func(f *flag.Flag) {
		value, description := flag.UnquoteUsage(f)
		label := "--" + f.Name
		if value != "" {
			label += " " + strings.ToUpper(value)
		}
		if f.DefValue != "" && (value != "" || f.DefValue != "false") {
			description += " (default: " + f.DefValue + ")"
		}
		options = append(options, option{label, description})
		width = max(width, len(label))
	})
	h.heading("Options")
	for _, opt := range options[1:] {
		h.row(opt.label, opt.description, width)
	}
	h.row(options[0].label, options[0].description, width)
}

type helpWriter struct {
	out     io.Writer
	color   bool
	restore func()
}

func newHelpWriter(out *os.File) helpWriter {
	h := helpWriter{out: out}
	if os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		h.color, h.restore = helpTerminalColor(out.Fd())
	}
	return h
}

func (h helpWriter) restoreTerminal() {
	if h.restore != nil {
		h.restore()
	}
}

func (h helpWriter) style(code, text string) string {
	if h.color {
		return "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	return text
}

func (h helpWriter) heading(title string) {
	fmt.Fprintln(h.out, "\n"+h.style("1", title))
}

func (h helpWriter) row(label, description string, width int) {
	const lineWidth = 80
	indent := width + 4
	prefix := "  " + h.style("36", label) + strings.Repeat(" ", indent-2-len(label))
	line := ""
	for _, word := range strings.Fields(description) {
		if line != "" && indent+len(line)+1+len(word) > lineWidth {
			fmt.Fprintln(h.out, prefix+line)
			prefix = strings.Repeat(" ", indent)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	fmt.Fprintln(h.out, prefix+line)
}
