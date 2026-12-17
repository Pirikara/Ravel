package oci

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestCommandReleaseDoesNotRewriteGoModule(t *testing.T) {
	const mod = "github.com/jwilder/dockerize"
	for _, tt := range []struct{ path, module, flags, want string }{
		{mod, "(devel)", "-X main.buildVersion=v0.8.0", "v0.8.0"},
		{"dockerize", "(devel)", "-X main.buildVersion=v0.7.0", "v0.7.0"},
		{mod, "v0.17.1+dirty", "-X main.buildVersion=v0.17.1", "v0.17.1+dirty"},
		{mod, "(devel)", "-X main.buildVersion=v0.6.1 -X main.buildVersion=v0.7.0", ""},
		{"example.org/other", "(devel)", "-X main.buildVersion=v1.2.3", "v1.2.3"},
		{"example.org/tool/cmd/other", "(devel)", "-s -w -X=main.Version=2.3.1-rc.2+linux", "2.3.1-rc.2+linux"},
		{"example.org/tool", "(devel)", "-X other.version=v3.2.1", ""},
		{"example.org/tool", "(devel)", "-X main.Version=v3.2.1 -X main.BuildVersion=v5.0.0", ""},
		{"example.org/tool", "(devel)", "-X main.version=v1.2.3+build.6", "v1.2.3+build.6"},
		{"example.org/tool", "(devel)", "-X main.version=devel", ""},
		{"example.org/tool", "(devel)", "-X main.Version=v1.0.0 -X main.version=v2.0.0", ""},
	} {
		info := &debug.BuildInfo{Path: tt.path, Main: debug.Module{Path: tt.path, Version: tt.module}, GoVersion: "go1.23.0", Settings: []debug.BuildSetting{{Key: "-ldflags", Value: tt.flags}}}
		doc, ok, err := goBuildInfoDocument(info, "digest", "source", "test", "bin/dockerize")
		if err != nil || !ok {
			t.Fatal(err)
		}
		supplementGoCommand(&doc, info, nil)
		if len(doc.Components) != 2 {
			t.Fatalf("unexpected inventory: %#v", doc.Components)
		}
		for _, c := range doc.Components {
			if c.Kind == "application" && (c.Version != tt.want || tt.module == "(devel)" && strings.Contains(c.PURL, "@")) {
				t.Fatalf("%#v: %#v", tt, c)
			}
		}
	}
}
