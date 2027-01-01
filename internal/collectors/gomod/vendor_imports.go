package gomod

import (
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const (
	maxVendorImportPackages = 4096
	maxVendorImportEntries  = 8192
	maxVendorImportBytes    = 32 << 20
	maxVendorSourceFile     = 1 << 20
)

// The vendor index supplies package ownership. Only an observed import can
// link different modules, and the scanner does not choose a build environment.
func addVendoredImports(doc *model.Document, vendorDir string, modules []vendorModule, refs map[string]string, ambiguous map[string]bool) {
	owners := map[string]string{}
	for _, entry := range modules {
		for _, pkg := range entry.packages {
			ref := refs[entry.path]
			if prev, exists := owners[pkg]; ambiguous[entry.path] || exists && prev != ref {
				ref = ""
			}
			owners[pkg] = ref
			if len(owners) > maxVendorImportPackages {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_limited"})
				return
			}
		}
	}
	info, err := os.Lstat(vendorDir)
	if err != nil || !info.IsDir() {
		return
	}
	root, err := os.OpenRoot(vendorDir)
	if err != nil {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_unavailable"})
		return
	}
	defer root.Close()
	var packages []string
	for pkg, owner := range owners {
		if owner != "" {
			packages = append(packages, pkg)
		}
	}
	slices.Sort(packages)
	for _, pkg := range packages {
		if !vendoredPackageDir(root, filepath.FromSlash(pkg)) {
			delete(owners, pkg)
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_unavailable", Name: pkg})
		}
	}
	seen := map[[2]string]bool{}
	entriesLeft, scannedBytes := maxVendorImportEntries, 0
	for _, pkg := range packages {
		from := owners[pkg]
		if from == "" {
			continue
		}
		relative := filepath.FromSlash(pkg)
		entries, ok := vendoredSourceEntries(root, relative, entriesLeft+1)
		if !ok {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_unavailable", Name: pkg})
			continue
		}
		entriesLeft -= len(entries)
		if entriesLeft < 0 {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_limited"})
			return
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".go") ||
				strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
				continue
			}
			if scannedBytes >= maxVendorImportBytes {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_limited"})
				return
			}
			member := filepath.Join(relative, name)
			data, ok := readVendoredSource(root, member, min(maxVendorSourceFile, maxVendorImportBytes-scannedBytes))
			scannedBytes += len(data)
			if !ok {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_unavailable", Name: filepath.ToSlash(member)})
				continue
			}
			input := filepath.Join(vendorDir, member)
			doc.Sources = append(doc.Sources, input)
			lines := token.NewFileSet()
			source, err := parser.ParseFile(lines, input, data, parser.ImportsOnly|parser.SkipObjectResolution)
			if err != nil {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "vendor_imports_unavailable", Name: filepath.ToSlash(member)})
				continue
			}
			inputEvidence := common.NewEvidenceSource(input, "go-vendor-import", data)
			for _, spec := range source.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				to := owners[imported]
				pair := [2]string{from, to}
				if err != nil || to == "" || from == to || seen[pair] {
					continue
				}
				seen[pair] = true
				evidence := inputEvidence.At("")
				evidence.Line = lines.PositionFor(spec.Pos(), false).Line
				evidence.Method = "source-import-analysis"
				doc.Edges = append(doc.Edges, model.Edge{
					From: from, To: to, Kind: "depends_on", Condition: "build=unverified", Evidence: evidence,
				})
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "conditional_graph", Name: pkg})
			}
		}
	}
}

func vendoredPackageDir(root *os.Root, packageDir string) bool {
	current := ""
	for _, part := range strings.Split(packageDir, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := root.Lstat(current)
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

func vendoredSourceEntries(root *os.Root, packageDir string, limit int) ([]os.DirEntry, bool) {
	dir, err := root.Open(packageDir)
	if err != nil {
		return nil, false
	}
	defer dir.Close()
	entries, err := dir.ReadDir(limit)
	if err != nil && err != io.EOF {
		return nil, false
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, true
}

func readVendoredSource(root *os.Root, name string, limit int) ([]byte, bool) {
	file, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	return data, err == nil && len(data) <= limit
}
