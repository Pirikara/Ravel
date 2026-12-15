package oci

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
)

const (
	rustupManifestPath = "lib/rustlib/multirust-channel-manifest.toml"
	// Some GNU/Linux rustc launchers carry several MiB of debug metadata.
	// The aggregate limit on captured image files still applies.
	maxRustcLauncherBytes = 8 << 20
)

var rustcRelease = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+(?:-nightly|-beta(?:\.[0-9]+)?)?) \([0-9a-f]{9,40} [0-9]{4}-[0-9]{2}-[0-9]{2}\)$`)
var rustcDriver = regexp.MustCompile(`^librustc_driver-[0-9a-f]{16}\.so$`)

func isRustupManifestPath(name string) bool {
	return name == rustupManifestPath || strings.HasSuffix(name, "/"+rustupManifestPath)
}

func isRustcLauncherPath(name string) bool {
	return name == "bin/rustc" || strings.HasSuffix(name, "/bin/rustc")
}

func isRustcDriverPath(name string) bool {
	return strings.HasSuffix(name, ".so") && path.Base(path.Dir(name)) == "lib" && rustcDriver.MatchString(path.Base(name))
}

// Retain a bounded launcher or the ELF header of its named driver in the
// overlay. Replay the bytes so other collectors can inspect the same entry.
func captureRustcFile(input io.Reader, name string, size int64, executable bool, change *layerChange, total *int) (io.Reader, error) {
	launcher := executable && isRustcLauncherPath(name)
	if !launcher && !isRustcDriverPath(name) {
		return input, nil
	}
	if _, duplicate := change.systemFiles[name]; duplicate {
		return nil, fmt.Errorf("duplicate OCI compiler file: %s", name)
	}
	if len(change.systemFiles) >= maxImageSystemFiles {
		change.systemLimited = true
		return input, nil
	}
	n := min(size, 64)
	if launcher {
		if size > maxRustcLauncherBytes {
			change.systemFiles[name] = imageSystemFile{status: "limited"}
			return input, nil
		}
		n = size
	}
	if int64(*total)+n > maxImageSystemTotal {
		change.systemFiles[name] = imageSystemFile{status: "limited"}
		change.systemLimited = true
		return input, nil
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(input, data); err != nil {
		return nil, err
	}
	change.systemFiles[name] = imageSystemFile{data: data}
	*total += len(data)
	return io.MultiReader(bytes.NewReader(data), input), nil
}

func rustcDriverHeader(data []byte, architecture string) bool {
	if len(data) < 64 || !isELFMagic(data[:4]) || data[4] != byte(elf.ELFCLASS64) || data[5] != byte(elf.ELFDATA2LSB) || data[6] != 1 || elf.Type(binary.LittleEndian.Uint16(data[16:18])) != elf.ET_DYN {
		return false
	}
	return rustcMachine(elf.Machine(binary.LittleEndian.Uint16(data[18:20])), architecture)
}

func rustcMachine(machine elf.Machine, architecture string) bool {
	return architecture == "arm64" && machine == elf.EM_AARCH64 || architecture == "amd64" && machine == elf.EM_X86_64
}

// A channel manifest lists even uninstalled packages. Bind its rustc release
// to a final executable in the same sysroot, including the commit and date.
func collectRustcInstallation(doc *model.Document, files map[string]imageSystemFile, name, architecture string) {
	launcherName := path.Join(strings.TrimSuffix(name, rustupManifestPath), "bin/rustc")
	manifest, launcher := files[name], files[launcherName]
	if launcher.status == "limited" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "rustc_launcher_scan_limited", Name: launcherName})
		return
	}
	if len(launcher.data) == 0 {
		return
	}
	var channel struct {
		Version string `toml:"manifest-version"`
		Pkg     struct{ Rustc struct{ Version string } }
	}
	if manifest.status != "" || toml.Unmarshal(manifest.data, &channel) != nil || channel.Version != "2" {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "rustc_installation_unverified", Name: name})
		return
	}
	release := channel.Pkg.Rustc.Version
	match := rustcRelease.FindStringSubmatch(release)
	driver := rustcLauncherDriver(launcher.data, architecture, release)
	driverName := path.Join(strings.TrimSuffix(name, rustupManifestPath), "lib", driver)
	driverFile := files[driverName]
	if match == nil || driver == "" || !rustcDriverHeader(driverFile.data, architecture) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "rustc_installation_unverified", Name: launcherName})
		return
	}
	source := "oci:" + manifest.layer + "!/" + name
	digest := fmt.Sprintf("%x", sha256.Sum256(launcher.data))
	ev := model.Evidence{Collector: "rustup-channel-manifest", InputPath: source, InputDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(manifest.data)), Pointer: "pkg.rustc.version", Method: "installed-toolchain-manifest"}
	marker := model.Evidence{Collector: "rustc-launcher-elf", InputPath: "oci:" + launcher.layer + "!/" + launcherName, InputDigest: "sha256:" + digest, Pointer: "elf/.comment", Method: "corroborating-build-version"}
	linked := model.Evidence{Collector: "rustc-driver-elf", InputPath: "oci:" + driverFile.layer + "!/" + driverName, Pointer: "elf/header", Method: "linked-driver-in-sysroot"}
	id := "rustc:" + common.ID(launcherName+"\x00"+digest)
	doc.Components = append(doc.Components, model.Component{ID: id, Kind: "application", Name: "rustc", Version: match[1], Context: "location=/" + launcherName, Hashes: []model.Hash{{Alg: "SHA-256", Content: digest}}, Evidence: []model.Evidence{ev, marker, linked}})
	doc.Edges = append(doc.Edges, model.Edge{From: "root", To: id, Kind: "installed", Evidence: ev})
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "rustc_graph_unavailable", Name: launcherName}, model.Issue{Code: "rustc_origin_unavailable", Name: launcherName})
}

func rustcLauncherDriver(data []byte, architecture, release string) string {
	if guardELFMetadata(data) != nil {
		return ""
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil || f.Type != elf.ET_DYN && f.Type != elf.ET_EXEC {
		return ""
	}
	if !rustcMachine(f.Machine, architecture) {
		return ""
	}

	dynamic := f.SectionByType(elf.SHT_DYNAMIC)
	if dynamic == nil || int(dynamic.Link) >= len(f.Sections) {
		return ""
	}
	strtab := f.Sections[dynamic.Link]
	comment := f.Section(".comment")
	if strtab.Type != elf.SHT_STRTAB || comment == nil || comment.Type != elf.SHT_PROGBITS {
		return ""
	}
	for _, s := range []*elf.Section{dynamic, strtab, comment} {
		if strings.HasPrefix(s.Name, ".zdebug") || s.Flags&elf.SHF_COMPRESSED != 0 || s.Size > uint64(len(data)) || s.Offset > uint64(len(data))-s.Size {
			return ""
		}
	}
	libraries, err := f.ImportedLibraries()
	if err != nil {
		return ""
	}
	driver := ""
	for _, lib := range libraries {
		if rustcDriver.MatchString(lib) {
			if driver != "" {
				return ""
			}
			driver = lib
		}
	}
	if driver == "" {
		return ""
	}
	found := false
	for stamp := range bytes.SplitSeq(data[comment.Offset:comment.Offset+comment.Size], []byte{0}) {
		if version, ok := bytes.CutPrefix(stamp, []byte("rustc version ")); ok {
			if string(version) != release {
				return ""
			}
			found = true
		}
	}
	if !found {
		return ""
	}
	return driver
}
