package oci

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"regexp"
	"runtime/debug"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/Pirikara/Ravel/internal/model"
)

// A command may have a release even though its main module is (devel).
// Keep the module PURL unversioned and retain the original build evidence.
func supplementGoCommand(doc *model.Document, info *debug.BuildInfo, reader io.ReaderAt) {
	if info.Main.Version != "(devel)" && info.Main.Version != "" || info.Path == "" || len(doc.Components) == 0 {
		return
	}
	release := linkerRelease(goSetting(info, "-ldflags"))
	if reader != nil && (info.Main.Path != "" || info.Path == "command-line-arguments") {
		if f := goCommandELF(reader); f != nil {
			release.merge(commandSymbols(f))
		}
	}
	if release.invalid || release.version == "" {
		return
	}
	for i := range doc.Components {
		c := &doc.Components[i]
		if c.Kind == "application" && c.Version == "" && len(c.Evidence) > 0 {
			c.Version = release.version
			ev := c.Evidence[0]
			ev.Pointer, ev.Method = release.key, "embedded-command-version"
			c.Evidence = append(c.Evidence, ev)
			return
		}
	}
}

// Only consider assignments belonging to the main package. A version in a
// linked dependency, the Go toolchain or the filename is not a command release.
func commandVariable(name string) bool {
	switch name {
	case "main.version", "main.Version", "main.buildVersion", "main.BuildVersion":
		return true
	}
	return false
}

type commandReleaseEvidence struct {
	version, key string
	invalid      bool
}

var commandRelease = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+].+)?$`)

func (r *commandReleaseEvidence) add(version, key string) {
	if len(version) > 128 || !commandRelease.MatchString(version) || !semver.IsValid("v"+strings.TrimPrefix(version, "v")) || r.version != "" && r.version != version {
		r.invalid = true
		return
	}
	r.version, r.key = version, key
}

func (r *commandReleaseEvidence) merge(other commandReleaseEvidence) {
	if other.invalid {
		r.invalid = true
	}
	if other.version != "" {
		r.add(other.version, other.key)
	}
}

func linkerRelease(flags string) (result commandReleaseEvidence) {
	if len(flags) > 16384 || strings.ContainsAny(flags, "'\"\\") {
		return
	}
	args := strings.Fields(flags)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-X" && i+1 < len(args):
			i++
			arg = args[i]
		case strings.HasPrefix(arg, "-X="):
			arg = arg[3:]
		case arg == "-s" || arg == "-w" || arg == "-buildid=":
			continue
		default:
			// Do not reinterpret a value consumed by an unfamiliar linker option.
			return commandReleaseEvidence{}
		}
		name, value, ok := strings.Cut(arg, "=")
		if !ok {
			return commandReleaseEvidence{}
		}
		if commandVariable(name) {
			result.add(value, "buildinfo/settings/-ldflags/"+name)
		}
	}
	return
}

func goCommandELF(reader io.ReaderAt) *elf.File {
	// ELF tables were checked before invoking buildinfo.Read.
	var magic [4]byte
	if _, err := reader.ReadAt(magic[:], 0); err != nil || !isELFMagic(magic[:]) {
		return nil
	}
	f, err := elf.NewFile(reader)
	if err != nil || f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return nil
	}
	return f
}

// Bound reads independently of the binary size, including disk-backed inputs.
func commandSymbols(f *elf.File) (result commandReleaseEvidence) {
	table, ro := f.SectionByType(elf.SHT_SYMTAB), f.Section(".rodata")
	if table == nil || !readOnlyELFSection(ro) || table.Entsize != 24 || table.Size%24 != 0 || table.Size > 4<<20 || table.Flags&elf.SHF_COMPRESSED != 0 || uint64(table.Link) >= uint64(len(f.Sections)) {
		return
	}
	names := f.Sections[table.Link]
	if names.Type != elf.SHT_STRTAB || names.Size > 4<<20 || names.Flags&elf.SHF_COMPRESSED != 0 {
		return
	}
	str, err := names.Data()
	if err != nil {
		return
	}
	symbols, err := table.Data()
	if err != nil {
		return
	}
	for ; len(symbols) >= 24; symbols = symbols[24:] {
		i := binary.LittleEndian.Uint32(symbols)
		if uint64(i) >= uint64(len(str)) {
			continue
		}
		key := str[i:][:min(32, len(str[i:]))]
		end := bytes.IndexByte(key, 0)
		if end < 0 {
			continue
		}
		name, ok := strings.CutSuffix(string(key[:end]), ".str")
		if !ok || !commandVariable(name) {
			continue
		}
		idx := binary.LittleEndian.Uint16(symbols[6:])
		off, n := binary.LittleEndian.Uint64(symbols[8:])-ro.Addr, binary.LittleEndian.Uint64(symbols[16:])
		if int(idx) >= len(f.Sections) || f.Sections[idx] != ro || off > ro.Size || n == 0 || n > 129 || n > ro.Size-off {
			result.invalid = true
			return
		}
		var buf [129]byte
		if _, err := ro.ReadAt(buf[:n], int64(off)); err != nil {
			result.invalid = true
			return
		}
		result.add(string(bytes.TrimSuffix(buf[:n], []byte{0})), "elf/.symtab/"+name+".str")
	}
	return
}

func goSetting(info *debug.BuildInfo, key string) string {
	var value string
	for _, item := range info.Settings {
		if item.Key == key {
			if value != "" {
				return ""
			}
			value = item.Value
		}
	}
	return value
}
