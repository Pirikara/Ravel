package oci

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"path"
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

type sharedObject struct {
	stem     string
	evidence model.Evidence
}

var librarySONAME = regexp.MustCompile(`^(lib[A-Za-z0-9_+.-]+)\.so(?:\.[0-9]+)*$`)

// Only the object's DT_SONAME is its own identity. DT_NEEDED records and
// incidental strings in .dynstr identify neither the file nor its version.
func (e imageELF) sharedObject(base string) *sharedObject {
	if e.file.Type != elf.ET_DYN || !librarySONAME.MatchString(base) {
		return nil
	}
	dyn := e.file.SectionByType(elf.SHT_DYNAMIC)
	if dyn == nil || dyn.Size > 64<<10 || dyn.Entsize != 16 || dyn.Size%16 != 0 || uint64(dyn.Link) >= uint64(len(e.file.Sections)) {
		return nil
	}
	names := e.file.Sections[dyn.Link]
	if names.Type != elf.SHT_STRTAB {
		return nil
	}
	str := e.section(names)
	var soname string
	for d := e.section(dyn); len(d) >= 16; d = d[16:] {
		switch elf.DynTag(binary.LittleEndian.Uint64(d)) {
		case elf.DT_NULL:
			parts := librarySONAME.FindStringSubmatch(soname)
			if parts == nil || (base != soname && !strings.HasPrefix(base, soname+".")) {
				return nil
			}
			return &sharedObject{stem: parts[1]}
		case elf.DT_SONAME:
			i := binary.LittleEndian.Uint64(d[8:])
			if soname != "" || i >= uint64(len(str)) {
				return nil
			}
			end := bytes.IndexByte(str[i:], 0)
			if end <= 0 || end > 255 {
				return nil
			}
			soname = string(str[i : i+uint64(end)])
		}
	}
	return nil
}

func isPkgConfig(name string) bool {
	return strings.HasSuffix(name, ".pc") && path.Base(path.Dir(name)) == "pkgconfig"
}

// Expand only previously defined variables in this file, with bounded output.
// No shell, host environment or external pkg-config search path is involved.
func pcValue(s string, vars map[string]string) (string, bool) {
	var b strings.Builder
	for {
		before, rest, ok := strings.Cut(s, "$")
		if len(before)+b.Len() > 4096 {
			return "", false
		}
		b.WriteString(before)
		if !ok {
			return b.String(), true
		}
		key, tail, closed := strings.Cut(rest, "}")
		if !closed || !strings.HasPrefix(key, "{") {
			return "", false
		}
		value, known := vars[key[1:]]
		if !known || len(value)+b.Len() > 4096 {
			return "", false
		}
		b.WriteString(value)
		s = tail
	}
}

// A .pc file may describe a set of libraries or a build tree. Accept only
// an unambiguous single -l target in its own installed libdir.
func pcLibrary(name string, data []byte) (stem, version string) {
	dir := path.Dir("/" + name)
	vars := map[string]string{"pcfiledir": dir}
	fields := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.IndexAny(line, ":=")
		if i < 1 {
			return "", ""
		}
		k := strings.TrimSpace(line[:i])
		dest := fields
		if line[i] == '=' {
			dest = vars
			if k != "prefix" && k != "exec_prefix" && k != "libdir" && k != "sharedlibdir" && k != "version" {
				continue
			}
		} else if k != "Name" && k != "Libs" && k != "Version" {
			continue
		}
		if _, dup := dest[k]; dup {
			return "", ""
		}
		v, ok := pcValue(strings.TrimSpace(line[i+1:]), vars)
		if !ok {
			return "", ""
		}
		dest[k] = v
	}
	libdir := vars["libdir"]
	// A multiarch pkgconfig directory can be one level below the
	// generic library directory declared by the package.
	physical := path.Dir(dir)
	multiarch := path.Clean(libdir) == path.Dir(physical) && (path.Base(physical) == "aarch64-linux-gnu" || path.Base(physical) == "x86_64-linux-gnu")
	if !path.IsAbs(libdir) || path.Clean(libdir) != physical && !multiarch || fields["Name"] == "" || !metadataToken.MatchString(fields["Version"]) {
		return "", ""
	}
	for _, flag := range strings.Fields(fields["Libs"]) {
		switch {
		case strings.HasPrefix(flag, "-L"):
			if path.Clean(flag[2:]) != path.Clean(libdir) {
				return "", ""
			}
		case strings.HasPrefix(flag, "-l"):
			if stem != "" || !metadataToken.MatchString(flag[2:]) {
				return "", ""
			}
			stem = "lib" + flag[2:]
		default:
			return "", ""
		}
	}
	id := strings.TrimSuffix(path.Base(name), ".pc")
	// Some modules put "lib" after the linker stem instead of before
	// it. In that case require agreement with the declared name as well.
	suffixName := strings.TrimPrefix(stem, "lib") + "lib"
	if stem == "" || id != stem && "lib"+id != stem && !(id == suffixName && fields["Name"] == id) {
		return "", ""
	}
	return stem, fields["Version"]
}

func resolveSharedObjects(binaries map[string]elfBinaryState, files map[string]imageSystemFile, project string) {
	// Count surviving providers across all layers before resolving any pair.
	providers := map[string]string{}
	for name, b := range binaries {
		if b.library == nil {
			continue
		}
		key := path.Join(path.Dir(name), b.library.stem)
		if _, dup := providers[key]; dup {
			providers[key] = ""
		} else {
			providers[key] = name
		}
	}
	type record struct {
		name, version string
		file          imageSystemFile
	}
	records := map[string]record{}
	for name, file := range files {
		if !isPkgConfig(name) {
			continue
		}
		delete(files, name)
		if file.status != "" {
			continue
		}
		stem, version := pcLibrary(name, file.data)
		if stem == "" {
			continue
		}
		key := path.Join(path.Dir(path.Dir(name)), stem)
		if _, dup := records[key]; dup {
			records[key] = record{}
		} else {
			records[key] = record{name, version, file}
		}
	}
	for name, b := range binaries {
		// Count every SONAME provider above, but never overwrite a stronger identity.
		if b.library == nil || len(b.notes) != 0 || len(b.document.Components) != 0 || b.status != "" {
			continue
		}
		delete(binaries, name)
		lib := b.library
		key := path.Join(path.Dir(name), lib.stem)
		rec := records[key]
		// Same layer avoids carrying stale metadata across a binary replacement.
		source := "oci:" + rec.file.layer + "!/"
		if providers[key] != name || rec.name == "" || lib.evidence.InputPath != source+name {
			continue
		}
		doc := elfDocument(project, name, lib.stem, "library", rec.version, lib.evidence)
		pc := elfEvidence(rec.file.data, source+rec.name, "Version", "pkg-config")
		doc.Components[0].Evidence = append(doc.Components[0].Evidence, pc)
		binaries[name] = elfBinaryState{document: doc}
	}
}
