package oci

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

type noteKey struct{ format, name, version, arch string }
type packageNote struct {
	noteKey
	evidence model.Evidence
	owner    *model.Evidence
}

var metadataToken = regexp.MustCompile(`^[a-zA-Z0-9_+~][a-zA-Z0-9_.+~:@-]{0,254}$`)

// UAPI.8 identifies the package that built the file. It does not prove that
// the package manager installed it, or that its other files were copied.
func (e imageELF) packageNotes() []packageNote {
	s := e.file.Section(".note.package")
	if s == nil || s.Type != elf.SHT_NOTE || s.Addralign != 4 || s.Flags&elf.SHF_ALLOC == 0 || s.Flags&elf.SHF_WRITE != 0 || s.Size > 64<<10 {
		return nil
	}
	for _, other := range e.file.Sections {
		if other != s && other.Name == s.Name {
			return nil
		}
	}
	return parsePackageNotes(e.section(s))
}

// Linkers can concatenate aligned notes. Keep each distinct build identity
// once per file, and reject a broken frame instead of guessing its boundary.
func parsePackageNotes(data []byte) []packageNote {
	var notes []packageNote
	seen := map[noteKey]bool{}
	for len(data) != 0 {
		if len(data) < 16 {
			return nil
		}
		n := uint64(binary.LittleEndian.Uint32(data[4:]))
		end := 16 + (n+3)&^uint64(3)
		if end > uint64(len(data)) {
			return nil
		}
		note := parsePackageNote(data[:end])
		if note == nil {
			return nil
		}
		if !seen[note.noteKey] {
			notes = append(notes, *note)
			seen[note.noteKey] = true
		}
		data = data[end:]
	}
	return notes
}

func parsePackageNote(data []byte) *packageNote {
	le := binary.LittleEndian
	if len(data) < 20 || len(data)%4 != 0 || le.Uint32(data) != 4 || le.Uint32(data[8:]) != 0xcafe1a7e || string(data[12:16]) != "FDO\x00" {
		return nil
	}
	n := uint64(le.Uint32(data[4:]))
	if n == 0 || (n+3)&^uint64(3) != uint64(len(data)-16) {
		return nil
	}
	body := bytes.TrimRight(data[16:], "\x00")
	if uint64(len(body)) >= n || !utf8.Valid(body) {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	values := map[string]string{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil
		}
		if _, duplicate := values[key]; duplicate {
			return nil
		}
		var value string
		switch key {
		case "name", "version", "architecture", "type":
			if d.Decode(&value) != nil || !metadataToken.MatchString(value) {
				return nil
			}
		default:
			var unused json.RawMessage
			if d.Decode(&unused) != nil {
				return nil
			}
		}
		values[key] = value
	}
	if _, err := d.Token(); err != nil || d.Decode(new(json.RawMessage)) != io.EOF || values["name"] == "" || values["version"] == "" {
		return nil
	}
	return &packageNote{noteKey: noteKey{values["type"], values["name"], values["version"], values["architecture"]}}
}

type noteIndex map[noteKey]int

// Keep one coordinate and every contributing file digest. Never reuse a
// single file's digest as the hash of an entire package.
func (index noteIndex) append(doc *model.Document, n packageNote) {
	var evidence []model.Evidence
	i, exists := index[n.noteKey]
	if exists {
		evidence = doc.Components[i].Evidence
	}
	evidence = append(evidence, n.evidence)
	if n.owner != nil {
		evidence = append(evidence, *n.owner)
	}
	if exists {
		doc.Components[i].Evidence = evidence
		return
	}
	index[n.noteKey] = len(doc.Components)
	id := "elf-package:" + common.ID(strings.Join([]string{n.format, n.name, n.version, n.arch}, "\x00"))
	context := "elf_package_note"
	if n.format != "" {
		context += ";package_type=" + n.format
	}
	doc.Components = append(doc.Components, model.Component{ID: id, Kind: "package", Name: n.name, Version: n.version, Platform: n.arch, Context: context, Evidence: evidence})
	doc.Edges = append(doc.Edges, model.Edge{From: "root", To: id, Kind: "observed", Evidence: n.evidence})
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "standalone_elf_graph_unavailable", Name: n.name}, model.Issue{Code: "standalone_elf_origin_unavailable", Name: n.name})
}
