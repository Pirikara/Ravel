package maven

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

type runtimePluginConfiguration struct {
	Toolchain    string `xml:"jdkToolchain>version"`
	EnforcerJava string `xml:"rules>requireJavaVersion>version"`
	Skip         string `xml:"skip"`
}
type runtimePlugin struct {
	GroupID       string                     `xml:"groupId"`
	ArtifactID    string                     `xml:"artifactId"`
	Configuration runtimePluginConfiguration `xml:"configuration"`
	Executions    []struct {
		Goals         []string                   `xml:"goals>goal"`
		Configuration runtimePluginConfiguration `xml:"configuration"`
	} `xml:"executions>execution"`
}

func recordPluginRuntimes(doc *model.Document, plugins []runtimePlugin, properties pomProperties, source common.EvidenceSource) {
	record := func(value, relation, policy, pointer string) {
		resolved, ok := expandPOMValue(strings.TrimSpace(value), properties)
		if !ok || resolved == "" {
			return
		}
		ev := source.At(pointer)
		ev.Method = "manifest-declaration"
		common.RecordRuntime(doc, "java", resolved, relation, policy, ev)
	}
	for i, p := range plugins {
		if p.GroupID != "" && p.GroupID != "org.apache.maven.plugins" {
			continue
		}
		base := fmt.Sprintf("/build/plugins/%d", i)
		switch p.ArtifactID {
		case "maven-compiler-plugin":
			record(p.Configuration.Toolchain, "selection", "maven-compiler", base+"/configuration/jdkToolchain/version")
			for j, execution := range p.Executions {
				if slices.Contains(execution.Goals, "compile") || slices.Contains(execution.Goals, "testCompile") {
					record(execution.Configuration.Toolchain, "selection", "maven-compiler", fmt.Sprintf("%s/executions/%d/configuration/jdkToolchain/version", base, j))
				}
			}
		case "maven-enforcer-plugin":
			for j, execution := range p.Executions {
				if !slices.Contains(execution.Goals, "enforce") {
					continue
				}
				skip := execution.Configuration.Skip
				if skip == "" {
					skip = p.Configuration.Skip
				}
				skip, ok := expandPOMValue(strings.TrimSpace(skip), properties)
				if !ok || skip != "" && !strings.EqualFold(skip, "false") {
					continue
				}
				v := execution.Configuration.EnforcerJava
				loc := fmt.Sprintf("%s/executions/%d", base, j)
				if v == "" {
					v = p.Configuration.EnforcerJava
					loc = base
				}
				record(v, "compatibility", "maven-enforcer", loc+"/configuration/rules/requireJavaVersion/version")
			}
		}
	}
}
