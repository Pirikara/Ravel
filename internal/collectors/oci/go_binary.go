package oci

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	goversion "go/version"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const (
	maxGoBinaryBytes         = 64 << 20
	maxGoBinaryDiskBytes     = 256 << 20
	maxOCIELFBytes           = 512 << 20
	maxELFBufferedLayerBytes = 1280 << 20
	maxELFSpoolLayerBytes    = 2 << 30
	maxGoBinaryFiles         = 1000
	maxGoBinaryImageFiles    = 10000
	maxGoBinaryModules       = 2000
	maxELFSectionNames       = 2 << 20
	goBuildInfoMagic         = "\xff Go buildinf:"
)

// Bound cumulative work independently. Each large executable uses one
// temporary file and cannot exhaust the budget for smaller shared objects.
type layerELFBudget struct{ buffered, spooled int64 }

func (b *layerELFBudget) reserve(size int64) bool {
	used, limit := &b.buffered, int64(maxELFBufferedLayerBytes)
	if size > maxGoBinaryBytes {
		used, limit = &b.spooled, maxELFSpoolLayerBytes
	}
	if size <= 0 || size > maxOCIELFBytes || size > limit-*used {
		return false
	}
	*used += size
	return true
}

var errGoBinaryModuleLimit = errors.New("Go binary contains too many module records")
var errGoBinaryIO = errors.New("could not spool Go binary")

// CollectGoBinaryFile reads embedded Go build information from one local ELF, Mach-O, or PE
// executable without loading the whole file into memory. A non-Go ELF is not
// recognized and contributes no document.
func CollectGoBinaryFile(filename, project, relativePath string) (model.Document, bool, error) {
	file, err := os.Open(filename)
	if err != nil {
		return model.Document{}, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return model.Document{}, false, err
	}
	if !info.Mode().IsRegular() {
		return model.Document{}, false, nil
	}
	if relativePath == "" {
		relativePath = filepath.Base(filename)
	}
	return CollectGoBinary(file, info.Size(), filename, project, filepath.ToSlash(relativePath))
}

// CollectGoBinary inventories the embedded build information of a seekable
// executable. Source identifies the original evidence, including an archive member.
func CollectGoBinary(reader io.ReaderAt, size int64, source, project, relativePath string) (model.Document, bool, error) {
	if size < 52 || size > maxGoBinaryDiskBytes {
		return model.Document{}, false, nil
	}
	prefix := make([]byte, 4)
	if _, err := reader.ReadAt(prefix, 0); err != nil || !isELFMagic(prefix) && !isMachOMagic(prefix) && !isPEMagic(prefix) {
		return model.Document{}, false, nil
	}
	found, err := hasGoBuildInfoMagic(io.NewSectionReader(reader, 0, size), size)
	if err != nil || !found {
		return model.Document{}, false, err
	}
	if err := guardLocalGoBinaryMetadata(reader, prefix, size); err != nil {
		return model.Document{}, false, err
	}
	hasher := sha256.New()
	if _, err := io.CopyN(hasher, io.NewSectionReader(reader, 0, size), size); err != nil {
		return model.Document{}, false, err
	}
	return readGoBuildInfo(reader, hex.EncodeToString(hasher.Sum(nil)), source, project, relativePath)
}

func isMachOMagic(prefix []byte) bool {
	return bytes.Equal(prefix, []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(prefix, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(prefix, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(prefix, []byte{0xfe, 0xed, 0xfa, 0xce})
}

func guardLocalGoBinaryMetadata(reader io.ReaderAt, prefix []byte, size int64) error {
	if isELFMagic(prefix) {
		return guardELFMetadataReader(reader, size)
	}
	if isPEMagic(prefix) {
		return guardPEMetadata(reader, size)
	}
	if !isMachOMagic(prefix) || size < 32 {
		return errors.New("unsupported executable format")
	}
	var order binary.ByteOrder = binary.LittleEndian
	if prefix[0] == 0xfe {
		order = binary.BigEndian
	}
	headerSize := int64(28)
	if prefix[0] == 0xcf || prefix[3] == 0xcf {
		headerSize = 32
	}
	header := make([]byte, headerSize)
	if _, err := reader.ReadAt(header, 0); err != nil {
		return err
	}
	commands := order.Uint32(header[16:20])
	commandBytes := order.Uint32(header[20:24])
	if commands > 4096 || commandBytes > 2<<20 || headerSize+int64(commandBytes) > size {
		return errors.New("Mach-O load commands exceed supported limit")
	}
	return nil
}

// inspectGoBinary reads module identities embedded by the Go linker. It is
// deliberately restricted to ELF: the OCI scanner currently targets Linux
// executables and checks the ELF tables before invoking debug/buildinfo.
func inspectGoBinary(data []byte, source, project, binaryPath string) (document model.Document, recognized bool, err error) {
	if len(data) == 0 || len(data) > maxGoBinaryBytes {
		return model.Document{}, false, errors.New("Go binary exceeds size limit")
	}
	if !bytes.Contains(data, []byte(goBuildInfoMagic)) {
		return model.Document{}, false, nil // Ordinary ELF executable.
	}
	if err := guardELFMetadata(data); err != nil {
		return model.Document{}, false, err
	}
	hash := sha256.Sum256(data)
	return readGoBuildInfo(bytes.NewReader(data), hex.EncodeToString(hash[:]), source, project, binaryPath)
}

type largeELFInspection struct {
	deno           denoBinaryState
	goDocument     model.Document
	goRecognized   bool
	goError        error
	rustDocument   model.Document
	rustRecognized bool
	rustError      error
}

// inspectLargeELFBinaries shares a single bounded spool across ELF collectors.
func inspectLargeELFBinaries(prefix []byte, reader io.Reader, size int64, source, project, binaryPath, denoArch string) (largeELFInspection, error) {
	if !isELFMagic(prefix) || size <= maxGoBinaryBytes || size > maxOCIELFBytes {
		return largeELFInspection{}, errors.New("invalid large ELF input")
	}
	file, err := os.CreateTemp("", "ravel-elf-")
	if err != nil {
		return largeELFInspection{}, fmt.Errorf("%w: %v", errGoBinaryIO, err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(file, hasher), io.MultiReader(bytes.NewReader(prefix), reader), size); err != nil {
		return largeELFInspection{}, fmt.Errorf("%w: %v", errGoBinaryIO, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return largeELFInspection{}, fmt.Errorf("%w: %v", errGoBinaryIO, err)
	}
	found, err := hasGoBuildInfoMagic(file, size)
	if err != nil {
		return largeELFInspection{}, fmt.Errorf("%w: %v", errGoBinaryIO, err)
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	result := largeELFInspection{}
	if denoArch != "" {
		result.deno, err = inspectDenoReader(file, size, digest, source, project, denoArch, binaryPath)
		if err != nil {
			return result, err
		}
	}
	if found {
		if err := guardELFMetadataReader(file, size); err != nil {
			result.goError = err
		} else {
			result.goDocument, result.goRecognized, result.goError = readGoBuildInfo(file, digest, source, project, binaryPath)
		}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return largeELFInspection{}, fmt.Errorf("%w: %v", errGoBinaryIO, err)
	}
	hasRustMarker, err := hasBinaryMarker(file, size, []byte(".dep-v0"))
	if err != nil {
		return largeELFInspection{}, fmt.Errorf("%w: %v", errGoBinaryIO, err)
	}
	if hasRustMarker {
		result.rustDocument, result.rustRecognized, result.rustError = inspectRustAuditableReader(file, size, digest, source, project, binaryPath)
	}
	return result, nil
}

func readGoBuildInfo(reader io.ReaderAt, digest, source, project, binaryPath string) (document model.Document, recognized bool, err error) {
	defer func() {
		if recover() != nil {
			document = model.Document{}
			recognized = false
			err = errors.New("malformed Go binary")
		}
	}()
	info, err := buildinfo.Read(reader)
	if err != nil {
		return model.Document{}, false, errors.New("unreadable Go build information")
	}
	document, recognized, err = goBuildInfoDocument(info, digest, source, project, binaryPath)
	if err == nil && recognized {
		supplementGoCommand(&document, info, reader)
	}
	return document, recognized, err
}

func goBuildInfoDocument(info *debug.BuildInfo, digest, source, project, binaryPath string) (model.Document, bool, error) {
	if len(info.Deps) > maxGoBinaryModules {
		return model.Document{}, false, errGoBinaryModuleLimit
	}
	evidence := model.Evidence{Collector: "go-buildinfo", InputPath: source, InputDigest: "sha256:" + digest, Method: "embedded-build-info"}
	doc := common.NewDocument(source, project, "go-binary", nil)
	outerID := "go-binary:" + common.ID(source+"\x00"+digest)
	outerVersion := ""
	if module.Check(info.Main.Path, info.Main.Version) == nil {
		outerVersion = info.Main.Version
	}
	goVersion := strings.Fields(info.GoVersion)
	version := ""
	if len(goVersion) > 0 {
		version = strings.SplitN(goVersion[0], "-X:", 2)[0]
	}
	outerEvidence := evidence
	if info.Path == "cmd/go" && info.Main.Path == "" && (path.Base(binaryPath) == "go" || path.Base(binaryPath) == "go.exe") && len(info.GoVersion) <= 64 && goversion.IsValid(info.GoVersion) {
		outerVersion = strings.TrimPrefix(info.GoVersion, "go")
		outerEvidence.Pointer = "buildinfo/goVersion"
	}
	context := "location=/" + binaryPath
	mainPURL := ""
	if info.Main.Path != "" && len(info.Main.Path) <= 255 && module.CheckPath(info.Main.Path) == nil {
		context += ";main_module=" + info.Main.Path
		mainPURL = common.GoMainModulePURL(info.Main.Path)
		if outerVersion != "" {
			mainPURL = common.GoModulePURL(info.Main.Path, outerVersion)
		}
		common.RecordGoPURLCompatibility(&doc, info.Main.Path, mainPURL, evidence)
	}
	mainPURLBasis := ""
	if mainPURL != "" {
		mainPURLBasis = "ecosystem_inferred"
	}
	doc.Components = append(doc.Components, model.Component{ID: outerID, Kind: "application", Name: path.Base(binaryPath), Version: outerVersion, Context: context, PURL: mainPURL, PURLBasis: mainPURLBasis, Hashes: []model.Hash{{Alg: "SHA-256", Content: digest}}, Evidence: []model.Evidence{outerEvidence}})
	doc.Edges = append(doc.Edges, model.Edge{From: "root", To: outerID, Kind: "installed", Evidence: evidence})
	if len(version) <= 64 && goversion.IsValid(version) {
		stdlibID := "go-binary:" + common.ID(source+"\x00stdlib\x00"+version)
		stdlibEvidence := evidence
		stdlibEvidence.Pointer = "buildinfo/goVersion"
		doc.Components = append(doc.Components, model.Component{ID: stdlibID, Kind: "package", Name: "stdlib", Version: version, Context: "binary=/" + binaryPath, Evidence: []model.Evidence{stdlibEvidence}})
		doc.Edges = append(doc.Edges, model.Edge{From: outerID, To: stdlibID, Kind: "embedded", Evidence: stdlibEvidence})
	} else {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_toolchain_unparsed", Name: binaryPath})
	}
	seen := map[string]bool{}
	for i, item := range info.Deps {
		if item == nil {
			continue
		}
		selected := item
		localPath := ""
		pointer := "buildinfo/deps/" + strconv.Itoa(i)
		moduleContext := "binary=/" + binaryPath
		if item.Replace != nil {
			selected = item.Replace
			pointer += "/replace"
			if modfile.IsDirectoryPath(selected.Path) {
				// A local build records the linked module under its import
				// path. The requested release does not identify those bytes.
				if (selected.Version != "" && selected.Version != "(devel)") ||
					len(selected.Path) > 4096 || strings.ContainsAny(selected.Path, "\x00\r\n\t") {
					doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_local_replacement_unresolved", Name: binaryPath})
					continue
				}
				localPath = selected.Path
				selected = &debug.Module{Path: item.Path}
			} else if item.Replace.Version == "" {
				doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_local_replacement_unresolved", Name: binaryPath})
				continue
			} else if module.CheckPath(item.Path) == nil && len(item.Path) <= 255 && len(item.Version) <= 128 {
				moduleContext += ";replaces=" + item.Path + "@" + item.Version
			}
		}
		checkPath := module.CheckPath
		if localPath != "" {
			checkPath = module.CheckImportPath
		}
		if len(selected.Path) > 255 || len(selected.Version) > 128 || checkPath(selected.Path) != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_module_unparsed", Name: binaryPath})
			continue
		}
		version := selected.Version
		purl := ""
		if version == "" || version == "(devel)" {
			version = ""
			if localPath == "" {
				purl = common.GoMainModulePURL(selected.Path)
			}
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_module_version_unavailable", Name: selected.Path, Scope: binaryPath})
		} else if module.Check(selected.Path, version) != nil {
			doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_module_unparsed", Name: binaryPath})
			continue
		} else {
			purl = common.GoModulePURL(selected.Path, version)
		}
		key := selected.Path + "\x00" + version
		if localPath != "" {
			key += "\x00local\x00" + localPath
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		componentID := "go-binary:" + common.ID(source+"\x00"+key)
		moduleEvidence := evidence
		moduleEvidence.Pointer = pointer
		if localPath != "" {
			doc.Origins = append(doc.Origins, model.Origin{Occurrence: componentID, Kind: "local", LocalPath: localPath, Status: "declared", Evidence: moduleEvidence})
		} else {
			common.RecordGoPURLCompatibility(&doc, selected.Path, purl, moduleEvidence)
		}
		basis := ""
		if purl != "" {
			basis = "ecosystem_inferred"
		}
		doc.Components = append(doc.Components, model.Component{ID: componentID, Kind: "package", Name: selected.Path, Version: version, Context: moduleContext, PURL: purl, PURLBasis: basis, Evidence: []model.Evidence{moduleEvidence}})
		doc.Edges = append(doc.Edges, model.Edge{From: outerID, To: componentID, Kind: "embedded", Evidence: moduleEvidence})
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "go_binary_graph_unavailable", Name: binaryPath}, model.Issue{Code: "go_binary_origin_unavailable", Name: binaryPath})
	common.Finalize(&doc)
	return doc, true, nil
}

// guardELFMetadata bounds the ELF tables and section-name string table that
// debug/elf reads eagerly. Compressed section-name tables are rejected before
// debug/buildinfo can inflate attacker-controlled declared sizes.
func guardELFMetadata(data []byte) error {
	return guardELFMetadataReader(bytes.NewReader(data), int64(len(data)))
}

func guardELFMetadataReader(reader io.ReaderAt, fileSize int64) error {
	if fileSize < 52 {
		return errors.New("invalid ELF header")
	}
	headerSize := 64
	if fileSize < int64(headerSize) {
		headerSize = int(fileSize)
	}
	data := make([]byte, headerSize)
	if n, err := reader.ReadAt(data, 0); err != nil || n != len(data) || !bytes.HasPrefix(data, []byte("\x7fELF")) {
		return errors.New("invalid ELF header")
	}
	var order binary.ByteOrder
	switch data[5] {
	case 1:
		order = binary.LittleEndian
	case 2:
		order = binary.BigEndian
	default:
		return errors.New("unsupported ELF byte order")
	}
	var phoff, shoff uint64
	var phentsize, phnum, shentsize, shnum, shstrndx uint16
	var minProgramHeader, minSectionHeader uint16
	switch data[4] {
	case 1: // ELF32
		phoff = uint64(order.Uint32(data[28:32]))
		shoff = uint64(order.Uint32(data[32:36]))
		phentsize, phnum = order.Uint16(data[42:44]), order.Uint16(data[44:46])
		shentsize, shnum, shstrndx = order.Uint16(data[46:48]), order.Uint16(data[48:50]), order.Uint16(data[50:52])
		minProgramHeader, minSectionHeader = 32, 40
	case 2: // ELF64
		if len(data) < 64 {
			return errors.New("truncated ELF64 header")
		}
		phoff = order.Uint64(data[32:40])
		shoff = order.Uint64(data[40:48])
		phentsize, phnum = order.Uint16(data[54:56]), order.Uint16(data[56:58])
		shentsize, shnum, shstrndx = order.Uint16(data[58:60]), order.Uint16(data[60:62]), order.Uint16(data[62:64])
		minProgramHeader, minSectionHeader = 56, 64
	default:
		return errors.New("unsupported ELF class")
	}
	if phnum == 0xffff || shstrndx == 0xffff || phnum > 4096 || shnum > 8192 {
		return errors.New("ELF header count exceeds supported limit")
	}
	if phnum > 0 && (phentsize < minProgramHeader || !tableWithinFile(phoff, uint64(phentsize), uint64(phnum), int(fileSize))) {
		return errors.New("invalid ELF program headers")
	}
	if shnum == 0 && shoff == 0 {
		return nil // Sectionless ELF can still carry Go build info in a segment.
	}
	if shnum == 0 || shentsize < minSectionHeader || !tableWithinFile(shoff, uint64(shentsize), uint64(shnum), int(fileSize)) {
		return errors.New("invalid ELF section headers")
	}
	if shstrndx == 0 {
		return nil
	}
	if shstrndx >= shnum {
		return errors.New("invalid ELF section-name index")
	}
	section := make([]byte, minSectionHeader)
	if n, err := reader.ReadAt(section, int64(shoff+uint64(shstrndx)*uint64(shentsize))); err != nil || n != len(section) {
		return errors.New("invalid ELF section-name header")
	}
	var flags, offset, size uint64
	if data[4] == 1 {
		flags = uint64(order.Uint32(section[8:12]))
		offset = uint64(order.Uint32(section[16:20]))
		size = uint64(order.Uint32(section[20:24]))
	} else {
		flags = order.Uint64(section[8:16])
		offset = order.Uint64(section[24:32])
		size = order.Uint64(section[32:40])
	}
	if flags&0x800 != 0 || size > maxELFSectionNames || !tableWithinFile(offset, 1, size, int(fileSize)) {
		return errors.New("ELF section-name table is compressed, oversized, or invalid")
	}
	return nil
}

func tableWithinFile(offset, entrySize, count uint64, length int) bool {
	return offset <= uint64(length) && entrySize <= uint64(length) && count <= (uint64(length)-offset)/entrySize
}

func isELFMagic(data []byte) bool {
	return bytes.Equal(data, []byte("\x7fELF"))
}

// hasGoBuildInfoMagic checks an oversized ELF stream without retaining its
// contents. A native binary should not be reported as an oversized Go binary.
func hasGoBuildInfoMagic(reader io.Reader, remaining int64) (bool, error) {
	return hasBinaryMarker(reader, remaining, []byte(goBuildInfoMagic))
}

func hasBinaryMarker(reader io.Reader, remaining int64, marker []byte) (bool, error) {
	if len(marker) == 0 {
		return false, errors.New("empty binary marker")
	}
	const chunkSize = 32 << 10
	buffer := make([]byte, chunkSize+len(marker)-1)
	tail := 0
	for remaining > 0 {
		chunk := int64(chunkSize)
		if remaining < chunk {
			chunk = remaining
		}
		n, err := io.ReadFull(reader, buffer[tail:tail+int(chunk)])
		if err != nil {
			return false, err
		}
		if bytes.Contains(buffer[:tail+n], marker) {
			return true, nil
		}
		keep := len(marker) - 1
		if tail+n < keep {
			keep = tail + n
		}
		copy(buffer[:keep], buffer[tail+n-keep:tail+n])
		tail = keep
		remaining -= int64(n)
	}
	return false, nil
}
