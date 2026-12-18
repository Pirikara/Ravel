package oci

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"path"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

// Standalone files share the OCI ELF byte budget and final-layer path index
// with the Go collector. No filename on its own establishes an identity.
type elfBinaryState struct {
	document  model.Document
	status    string
	library   *sharedObject
	notes     []packageNote
	md5, sha1 string
}

func inspectStandaloneELF(data []byte, source, project, name, arch string, executable, goRecognized bool) (state elfBinaryState, found bool) {
	base := path.Base(name)
	library := strings.Contains(base, ".so")
	if !library && !executable {
		return
	}
	if !library && !bytes.Contains(data, []byte(".note.package\x00")) && (goRecognized || !bytes.Contains(data, []byte(".gopclntab\x00"))) {
		return
	}
	if guardELFMetadata(data) != nil {
		return
	}
	defer func() {
		if recover() != nil {
			state = elfBinaryState{}
			found = false
		}
	}()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil || f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB ||
		!(arch == "amd64" && f.Machine == elf.EM_X86_64 || arch == "arm64" && f.Machine == elf.EM_AARCH64) ||
		(f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
		return
	}
	e := imageELF{f, data, f.Section(".rodata")}
	state.notes = e.packageNotes()
	if len(state.notes) > 0 {
		ev := elfEvidence(data, source, "elf/.note.package", "package-note")
		for i := range state.notes {
			state.notes[i].evidence = ev
		}
		found = true
	}
	if !goRecognized && !found && executable && readOnlyELFSection(e.ro) {
		if version, pointer := e.legacyGoCommand(base); pointer != "" {
			ev := elfEvidence(data, source, pointer, "go-command")
			return elfBinaryState{document: elfDocument(project, name, base, "application", version, ev)}, true
		}
	}
	if library {
		if lib := e.sharedObject(base); lib != nil {
			lib.evidence = elfEvidence(data, source, "elf/dynamic/DT_SONAME", "shared-object-name")
			state.library, found = lib, true
		}
	}
	return
}

func elfEvidence(data []byte, source, pointer, method string) model.Evidence {
	hash := sha256.Sum256(data)
	return model.Evidence{Collector: "standalone-elf", InputPath: source, InputDigest: "sha256:" + hex.EncodeToString(hash[:]), Pointer: pointer, Method: method}
}

func elfDocument(project, name, product, kind, version string, evidence model.Evidence) model.Document {
	digest := strings.TrimPrefix(evidence.InputDigest, "sha256:")
	source := evidence.InputPath
	doc := common.NewDocument(source, project, "standalone-elf", nil)
	id := "standalone-elf:" + common.ID(source+"\x00"+digest)
	doc.Components = append(doc.Components, model.Component{ID: id, Kind: kind, Name: product, Version: version, Context: "location=/" + name, Hashes: []model.Hash{{Alg: "SHA-256", Content: digest}}, Evidence: []model.Evidence{evidence}})
	doc.Edges = append(doc.Edges, model.Edge{From: "root", To: id, Kind: "installed", Evidence: evidence})
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "standalone_elf_graph_unavailable", Name: name}, model.Issue{Code: "standalone_elf_origin_unavailable", Name: name})
	if version == "" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "standalone_elf_version_unavailable", Name: name})
	}
	common.Finalize(&doc)
	return doc
}

type imageELF struct {
	file *elf.File
	data []byte
	ro   *elf.Section
}

func readOnlyELFSection(s *elf.Section) bool {
	return s != nil && s.Type == elf.SHT_PROGBITS && s.Flags&elf.SHF_ALLOC != 0 && s.Flags&(elf.SHF_WRITE|elf.SHF_COMPRESSED) == 0
}

func (e imageELF) section(s *elf.Section) []byte {
	if s == nil || s.Flags&elf.SHF_COMPRESSED != 0 || s.Type == elf.SHT_NOBITS || !tableWithinFile(s.Offset, 1, s.Size, len(e.data)) {
		return nil
	}
	return e.data[s.Offset : s.Offset+s.Size]
}

func (e imageELF) legacyGoCommand(base string) (string, string) {
	pcln := e.section(e.file.Section(".gopclntab"))
	if !bytes.Contains(pcln, []byte("\x00main.main\x00")) {
		return "", ""
	}
	// A Go main package and matching source layout corroborate the executable
	// name. Never turn unrelated library paths into a module or a repository.
	if !bytes.Contains(pcln, []byte("/"+base+"/main.go\x00")) && !bytes.Contains(pcln, []byte("/cmd/"+base+".go\x00")) {
		return "", ""
	}
	release := commandSymbols(e.file)
	if release.invalid || release.version == "" {
		return "", "elf/.gopclntab/main.main"
	}
	return release.version, release.key
}
