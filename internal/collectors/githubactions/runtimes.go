package githubactions

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"gopkg.in/yaml.v3"
)

// Match the action repository and input together. The action's own ref and
// setup-node's package-manager/cache versions are independent of the runtime.
var setupInputs = map[string][]struct{ input, runtime string }{
	"actions/setup-node": {{"node-version", "node"}}, "actions/setup-python": {{"python-version", "python"}},
	"actions/setup-go": {{"go-version", "go"}}, "actions/setup-java": {{"java-version", "java"}},
	"actions/setup-dotnet": {{"dotnet-version", "dotnet-sdk"}}, "ruby/setup-ruby": {{"ruby-version", "ruby"}},
	"denoland/setup-deno": {{"deno-version", "deno"}}, "oven-sh/setup-bun": {{"bun-version", "bun"}},
	"dart-lang/setup-dart": {{"sdk", "dart"}}, "subosito/flutter-action": {{"flutter-version", "flutter"}},
	"swift-actions/setup-swift": {{"swift-version", "swift"}}, "erlef/setup-beam": {{"otp-version", "erlang"}, {"elixir-version", "elixir"}, {"gleam-version", "gleam"}},
	"haskell-actions/setup": {{"ghc-version", "haskell"}}, "julia-actions/setup-julia": {{"version", "julia"}},
	"r-lib/actions/setup-r": {{"r-version", "r"}}, "dtolnay/rust-toolchain": {{"toolchain", "rust"}},
	"shivammathur/setup-php": {{"php-version", "php"}},
}

var matrixField = regexp.MustCompile(`^\$\{\{\s*matrix\.([a-zA-Z0-9_-]+)\s*\}\}$`)

var nodeLTS = regexp.MustCompile(`^lts/(?:\*|[a-zA-Z][a-zA-Z0-9-]*)$`)

func collectSetupRuntimes(doc *model.Document, source common.EvidenceSource, jobName string, job, step *yaml.Node, index int) {
	uses := mappingValue(step, "uses")
	if uses == nil || uses.Kind != yaml.ScalarNode {
		return
	}
	action, ref, ok := strings.Cut(uses.Value, "@")
	if !ok || !actionReference.MatchString(uses.Value) {
		return
	}
	pointer := fmt.Sprintf("/jobs/%s/steps/%d", strings.NewReplacer("~", "~0", "/", "~1").Replace(jobName), index)
	record := func(name string, node *yaml.Node, loc string) {
		if node == nil || node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && node.Tag != "!!int" && node.Tag != "!!float") {
			return
		}
		if strings.Contains(node.Value, "${{") {
			return
		}
		ev := source.At(loc)
		ev.Line = node.Line
		ev.Method = "workflow-analysis"
		for _, line := range strings.Split(node.Value, "\n") {
			line = strings.TrimSpace(line)
			if strings.Contains(line, "/") && !(name == "node" && nodeLTS.MatchString(line)) || strings.ContainsAny(line, "\\:`$") {
				continue
			}
			common.RecordScopedRuntime(doc, name, line, "selection", "ci-job="+jobName, ev.InputPath, ev)
		}
	}
	for _, field := range setupInputs[strings.ToLower(action)] {
		value := mappingValue(mappingValue(step, "with"), field.input)
		if value == nil {
			if action == "dtolnay/rust-toolchain" && (ref == "stable" || ref == "beta" || ref == "nightly") {
				ev := source.At(pointer + "/uses")
				ev.Line = uses.Line
				ev.Method = "workflow-analysis"
				common.RecordScopedRuntime(doc, "rust", ref, "selection", "ci-job="+jobName, ev.InputPath, ev)
			}
			continue
		}
		loc := pointer + "/with/" + field.input
		if m := matrixField.FindStringSubmatch(strings.TrimSpace(value.Value)); m != nil {
			matrix := mappingValue(mappingValue(job, "strategy"), "matrix")
			// Complex includes/exclusions and computed matrices require evaluation.
			if matrix == nil || len(matrix.Content) != 2 {
				continue
			}
			values := mappingValue(matrix, m[1])
			if values != nil && values.Kind == yaml.SequenceNode {
				for i, node := range values.Content {
					record(field.runtime, node, fmt.Sprintf("/jobs/%s/strategy/matrix/%s/%d", jobName, m[1], i))
				}
			}
			continue
		}
		record(field.runtime, value, loc)
	}
}
