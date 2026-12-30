package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkCollect measures the complete collector, including evidence for
// components and dependency edges, on a synthetic lockfile of increasing size.
func BenchmarkCollect(b *testing.B) {
	for _, size := range []int{100, 1000, 3000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			packages := map[string]lockPackage{
				"": {Name: "benchmark-app", Version: "1.0.0", Dependencies: map[string]string{"package-0": "1.0.0"}},
			}
			for i := range size {
				name := fmt.Sprintf("package-%d", i)
				pkg := lockPackage{
					Version:  "1.0.0",
					Resolved: new("https://registry.npmjs.org/" + name + "/-/" + name + "-1.0.0.tgz"),
				}
				if i+1 < size {
					pkg.Dependencies = map[string]string{fmt.Sprintf("package-%d", i+1): "1.0.0"}
				}
				packages["node_modules/"+name] = pkg
			}
			data, err := json.Marshal(lockfile{LockfileVersion: 3, Packages: packages})
			if err != nil {
				b.Fatal(err)
			}
			file := filepath.Join(b.TempDir(), "package-lock.json")
			if err := os.WriteFile(file, data, 0o600); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			b.ResetTimer()
			for b.Loop() {
				doc, err := Collect(file, "benchmark-app")
				if err != nil {
					b.Fatal(err)
				}
				if len(doc.Components) != size || len(doc.Edges) != size {
					b.Fatalf("unexpected graph: %d components, %d edges", len(doc.Components), len(doc.Edges))
				}
			}
		})
	}
}
