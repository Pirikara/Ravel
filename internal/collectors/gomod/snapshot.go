package gomod

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/version"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const (
	GraphSnapshotFile     = "module-graph.txt"
	SelectionSnapshotFile = "selected-modules.json"
	maxModuleSnapshot     = 16 << 20
	maxSnapshotModules    = 16000
	maxSnapshotEdges      = 100000
)

type snapshotModule struct {
	listedModule
	Indirect   bool `json:"Indirect"`
	recordLine int
}

type graphRequirement struct {
	from, to module.Version
	line     int
}

// CollectSnapshot compares a saved Go requirement graph to its saved build
// list. Only exact selected endpoints become module-to-module edges.
func CollectSnapshot(file, project string) (model.Document, error) {
	dir := filepath.Dir(file)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return model.Document{}, err
	}
	defer root.Close()
	selection, err := common.ReadLocalInput(root, SelectionSnapshotFile, maxModuleSnapshot)
	if err != nil {
		return model.Document{}, err
	}
	graph, err := common.ReadLocalInput(root, GraphSnapshotFile, maxModuleSnapshot)
	if err != nil {
		return model.Document{}, err
	}
	items, err := snapshotModules(selection)
	if err != nil {
		return model.Document{}, err
	}
	selected := map[string]string{}
	main := module.Version{}
	for _, row := range items {
		if row.Replace != nil || row.Error != nil {
			return model.Document{}, fmt.Errorf("Go snapshot requires an unreplaced, complete selection")
		}
		if _, found := selected[row.Path]; found {
			return model.Document{}, fmt.Errorf("duplicate Go snapshot module %s", row.Path)
		}
		if row.Main {
			if main.Path != "" || row.Version != "" || row.Indirect || module.CheckImportPath(row.Path) != nil {
				return model.Document{}, fmt.Errorf("invalid Go snapshot main module")
			}
			main.Path = row.Path
		} else if module.Check(row.Path, row.Version) != nil {
			return model.Document{}, fmt.Errorf("invalid Go snapshot module coordinate")
		}
		selected[row.Path] = row.Version
	}
	if main.Path == "" {
		return model.Document{}, fmt.Errorf("Go snapshot has no main module")
	}
	requirements, err := snapshotRequirements(graph, main, selected)
	if err != nil {
		return model.Document{}, err
	}
	graphPath, selectionPath := filepath.Join(dir, GraphSnapshotFile), filepath.Join(dir, SelectionSnapshotFile)
	doc := common.NewDocument(file, project, "go", nil)
	if file == graphPath {
		doc.Sources = append(doc.Sources, selectionPath)
	} else {
		doc.Sources = append(doc.Sources, graphPath)
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "transitive_graph_unavailable"})
	selector := common.NewEvidenceSource(selectionPath, "go-snapshot", selection)
	graphSource := common.NewEvidenceSource(graphPath, "go-snapshot", graph)
	selectionEvidence := func(i int) model.Evidence {
		evidence := selector.At(fmt.Sprintf("/modules/%d", i))
		evidence.Method = "resolver-output"
		if line := items[i].recordLine; line != 0 {
			evidence.Line, evidence.Pointer = line, ""
		}
		return evidence
	}
	refs := map[module.Version]string{}
	for i, row := range items {
		ev := selectionEvidence(i)
		if row.Main {
			refs[main] = recordMainModule(&doc, row.Path, ev)
			continue
		}
		ref := "go:" + common.ID(row.Path+"|"+row.Version+"|")
		refs[module.Version{Path: row.Path, Version: row.Version}] = ref
		purl := common.GoModulePURL(row.Path, row.Version)
		common.RecordGoPURLCompatibility(&doc, row.Path, purl, ev)
		doc.Components = append(doc.Components, model.Component{ID: ref, Kind: "package", Name: row.Path, Version: row.Version, PURL: purl, Evidence: []model.Evidence{ev}})
		addResolvedOrigin(&doc, ref, row.listedModule, ev)
	}
	rootPaths := map[string]bool{}
	seenEdges := map[[2]string]bool{}
	for _, edge := range requirements {
		if edge.from == main {
			rootPaths[edge.to.Path] = true
			continue
		}
		from, to := refs[edge.from], refs[edge.to]
		pair := [2]string{from, to}
		if from == "" || to == "" || from == to || seenEdges[pair] {
			continue
		}
		seenEdges[pair] = true
		ev := graphSource.At("")
		ev.Line, ev.Method = edge.line, "resolver-output"
		doc.Edges = append(doc.Edges, model.Edge{From: from, To: to, Kind: "depends_on", Evidence: ev})
	}
	for i, row := range items {
		if row.Main || row.Indirect {
			continue
		}
		if !rootPaths[row.Path] {
			return model.Document{}, fmt.Errorf("Go snapshot direct module %s has no root requirement", row.Path)
		}
		ev := selectionEvidence(i)
		doc.Edges = append(doc.Edges, model.Edge{From: refs[main], To: refs[module.Version{Path: row.Path, Version: row.Version}], Kind: "direct", Evidence: ev})
	}
	common.Finalize(&doc)
	return doc, nil
}

func snapshotModules(data []byte) ([]snapshotModule, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	offset, line := 0, 1
	nextLine := func() int {
		start := int(decoder.InputOffset())
		end := len(data) - len(bytes.TrimLeft(data[start:], " \t\r\n"))
		line += bytes.Count(data[offset:end], []byte{'\n'})
		offset = end
		return line
	}
	firstLine := nextLine()
	var first struct {
		snapshotModule
		Modules []snapshotModule `json:"modules"`
	}
	if err := decoder.Decode(&first); err != nil {
		return nil, fmt.Errorf("invalid Go snapshot selection: %w", err)
	}
	items := first.Modules
	if items == nil {
		first.recordLine = firstLine
		items = []snapshotModule{first.snapshotModule}
		for len(items) <= maxSnapshotModules {
			item := snapshotModule{recordLine: nextLine()}
			err := decoder.Decode(&item)
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("invalid Go snapshot selection: %w", err)
			}
			items = append(items, item)
		}
	} else if _, err := decoder.Token(); err != io.EOF || first.Path != "" {
		return nil, fmt.Errorf("invalid Go snapshot selection envelope")
	}
	if len(items) > maxSnapshotModules {
		return nil, fmt.Errorf("Go snapshot selection exceeds module limit")
	}
	return items, nil
}

func snapshotEndpoint(raw string, main module.Version) (module.Version, bool) {
	if raw == main.Path {
		return main, true
	}
	path, v, ok := strings.Cut(raw, "@")
	if !ok || path == main.Path {
		return module.Version{}, false
	}
	endpoint := module.Version{Path: path, Version: v}
	switch path {
	case "go":
		return endpoint, version.IsValid("go" + v)
	case "toolchain":
		return endpoint, version.IsValid(v)
	}
	return endpoint, module.Check(path, v) == nil
}

func snapshotRequirements(data []byte, main module.Version, selected map[string]string) ([]graphRequirement, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	adjacent := map[module.Version][]module.Version{}
	var edges []graphRequirement
	for line := 1; scanner.Scan(); line++ {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || line > maxSnapshotEdges {
			return nil, fmt.Errorf("invalid Go snapshot graph record at line %d", line)
		}
		from, okFrom := snapshotEndpoint(fields[0], main)
		to, okTo := snapshotEndpoint(fields[1], main)
		syntheticSource := from.Path == "go" || from.Path == "toolchain"
		if !okFrom || !okTo || to == main || syntheticSource && to.Path != "go" && to.Path != "toolchain" {
			return nil, fmt.Errorf("invalid Go snapshot graph endpoint at line %d", line)
		}
		edges = append(edges, graphRequirement{from, to, line})
		adjacent[from] = append(adjacent[from], to)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	reachable := map[module.Version]bool{main: true}
	queue := []module.Version{main}
	for len(queue) > 0 {
		from := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, to := range adjacent[from] {
			if to.Path != "go" && to.Path != "toolchain" && semver.Compare(to.Version, selected[to.Path]) > 0 {
				return nil, fmt.Errorf("Go snapshot requirement does not match the recorded selection: %s@%s", to.Path, to.Version)
			}
			if !reachable[to] {
				reachable[to] = true
				queue = append(queue, to)
			}
		}
	}
	for from := range adjacent {
		if !reachable[from] {
			return nil, fmt.Errorf("Go snapshot graph contains unreachable requirements")
		}
	}
	for path, v := range selected {
		if !reachable[module.Version{Path: path, Version: v}] {
			return nil, fmt.Errorf("Go snapshot selection is absent from the requirement graph: %s", path)
		}
	}
	return edges, nil
}
