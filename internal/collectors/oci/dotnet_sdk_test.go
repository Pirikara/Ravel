package oci

import (
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
)

func TestSDKReleaseRequiresMatchingDirectoryAndManagedCLI(t *testing.T) {
	const base = "usr/share/dotnet/sdk/8.0.428"
	for _, tc := range []struct {
		dir, release, assembly string
		want                   bool
	}{
		{base, "8.0.428", "dotnet", true},
		{base, "8.0.427", "dotnet", false},
		{base, "8.0.428", "other", false},
		{"home/app/sdk/8.0.428", "8.0.428", "dotnet", false},
	} {
		var doc model.Document
		files := map[string]imageSystemFile{tc.dir + "/.version": {data: []byte(strings.Repeat("a", 40) + "\r\n" + tc.release + "\r\n"), layer: "layer-one"}}
		assemblies := map[string]dotnetAssemblyState{tc.dir + "/dotnet.dll": {name: tc.assembly, digest: "sha256:" + strings.Repeat("b", 64), layer: "layer-two"}}
		collectDotnetSDKs(&doc, files, assemblies)
		if (len(doc.Components) == 1) != tc.want {
			t.Errorf("%+v: got %v", tc, doc.Components)
		}
	}
}
