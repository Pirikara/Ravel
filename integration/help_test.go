package integration_test

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

func TestCLIHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			out := helpOutput(t, args...)
			for _, want := range []string{"ravel <command>", "Create and combine SBOMs", "Explore and compare", "ravel help [command]"} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in help:\n%s", want, out)
				}
			}
		})
	}
	for _, command := range []string{"scan", "aws", "merge", "enrich", "explain", "graph", "diff", "vuln", "vex", "validate", "version", "update"} {
		t.Run(command, func(t *testing.T) {
			out := helpOutput(t, command, "--help")
			if !strings.HasPrefix(out, "ravel "+command+"\n") || !strings.Contains(out, "\nUsage\n") {
				t.Errorf("missing command usage:\n%s", out)
			}
			if command != "version" && !strings.Contains(out, "\nOptions\n") {
				t.Errorf("missing options:\n%s", out)
			}
			if alias := helpOutput(t, "help", command); alias != out {
				t.Errorf("'help %s' differed from '%s --help':\n%s", command, command, alias)
			}
		})
	}
	out := helpOutput(t, "scan", ".", "-h")
	for _, want := range []string{"ravel scan . --all --recursive", "--allow-network", "--format FORMAT", "(default: cyclonedx-json)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in scan help:\n%s", want, out)
		}
	}
}

func helpOutput(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(executable, args...)
	cmd.Env = append(cmd.Environ(), "TERM=xterm-256color", "NO_COLOR=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || stderr.Len() != 0 || bytes.Contains(out, []byte("\x1b[")) {
		t.Fatalf("%v: expected plain help on stdout, got %v\nstdout: %s\nstderr: %s", args, err, out, &stderr)
	}
	return string(out)
}

func TestCLIHelpUsageErrors(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
	}{
		{nil, "ravel <command>"},
		{[]string{"help", "missing-command"}, `unknown command "missing-command"`},
		{[]string{"scan", "--unknown-option"}, "usage: ravel scan"},
		{[]string{"merge"}, "usage: ravel merge"},
	} {
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(executable, tt.args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tt.want) {
			t.Errorf("%v: expected exit 2 and %q on stderr, got %v\nstdout: %s\nstderr: %s", tt.args, tt.want, err, &stdout, &stderr)
		}
	}
}
