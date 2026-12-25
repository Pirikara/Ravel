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

func TestSDKExceptionPreservesOrdinaryAssemblyBudget(t *testing.T) {
	budget := dotnetLayerBudget{assembly: 1 << 20, sdk: 2 << 20}
	if !budget.reserve("usr/share/dotnet/sdk/8.0.428/dotnet.dll", 2<<20) || !budget.reserve("app/Widget.dll", 1<<20) {
		t.Fatal("SDK reserve displaced a standalone assembly")
	}
	if budget.reserve("usr/share/dotnet/sdk/9.0.100/dotnet.dll", 1) || budget.reserve("app/Extra.dll", 1) {
		t.Fatal("exceeded exhausted layer budgets")
	}
}

func TestDotnetLayerBudgetAcrossLargeAssemblies(t *testing.T) {
	budget := dotnetLayerBudget{assembly: maxDotnetAssemblyLayerBytes, sdk: maxDotnetSDKReserveBytes}
	for i := 0; i < 8; i++ {
		if !budget.reserve("app/part.dll", 64<<20) {
			t.Fatalf("rejected DLL %d within 512 MiB layer allowance", i+1)
		}
	}
	if budget.reserve("app/extra.dll", 1) {
		t.Fatal("exceeded the shared assembly budget")
	}
	const cli = "usr/share/dotnet/sdk/8.0.428/dotnet.dll"
	if budget.reserve(cli, (20<<20)+1) || !budget.reserve(cli, 20<<20) || budget.reserve(cli, 1) {
		t.Fatal("SDK allowance must stay independently bounded at 20 MiB")
	}
}
