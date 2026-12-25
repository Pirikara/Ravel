package oci

import (
	"fmt"
	"strings"
	"testing"
)

func TestRubyCompatibilityBlockScopeAndBudget(t *testing.T) {
	var typed, fallback strings.Builder
	for i := range maxRubyDependenciesPerSpec {
		call := fmt.Sprintf("(%%q<dep%d>.freeze, [\">= 0\"])\n", i)
		typed.WriteString("s.add_runtime_dependency" + call)
		fallback.WriteString("s.add_dependency" + call)
	}
	const constructor = "Gem::Specification.new do |s|\n"
	block := "if s.respond_to? :specification_version then\ns.specification_version = 4\n" +
		"if Gem::Version.new(Gem::VERSION) >= Gem::Version.new('1.2.0') then\n" +
		typed.String() + "else\n" + fallback.String() + "end\nelse\n" + fallback.String() + "end\n"
	spec := constructor + block + "end\n"
	t.Run("count typed calls once", func(t *testing.T) {
		deps, issues, count := parseRubyRuntimeDependencies(rubyInstalledRecord{metadata: []byte(spec)})
		if len(issues) != 0 || len(deps) != maxRubyDependenciesPerSpec || count != len(deps) {
			t.Fatalf("dependencies=%d calls=%d issues=%v", len(deps), count, issues)
		}
	})
	for name, data := range map[string]string{
		"conditional constructor": "if false\n" + spec + "end\n",
		"conditional body":        constructor + "if false\n" + block + "end\nend\n",
		"extra closing end":       spec + "end\n",
	} {
		t.Run(name, func(t *testing.T) {
			deps, issues, _ := parseRubyRuntimeDependencies(rubyInstalledRecord{metadata: []byte(data)})
			if len(deps) != 0 || len(issues) != 1 || issues[0].Code != "ruby_installed_dependency_unparsed" {
				t.Fatalf("dependencies=%d issues=%v", len(deps), issues)
			}
		})
	}
}
