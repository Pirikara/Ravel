package apk

import (
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
)

type apkFile struct {
	line   int
	digest string
}

func (p *installedPackage) selectFile(owners common.FileOwners, dir, base string, line int) *apkFile {
	if base == "" || strings.Contains(base, "/") {
		return nil
	}
	name := "/" + base
	if dir != "" {
		name = "/" + dir + name
	}
	if owners[name] == nil {
		return nil
	}
	if p.files == nil {
		p.files = map[string]*apkFile{}
	}
	if p.files[name] != nil {
		owners[name].Ambiguous = true
		return nil
	}
	f := &apkFile{line: line}
	p.files[name] = f
	return f
}

type apkFileReader struct {
	dir       string
	active    bool
	truncated bool
	file      *apkFile
}

func (r *apkFileReader) read(p *installedPackage, owners common.FileOwners, field byte, value string, line int) {
	switch field {
	case 'F':
		r.dir, r.active, r.file = value, true, nil
	case 'R':
		if r.active {
			r.file = p.selectFile(owners, r.dir, value, line)
		}
	case 'Z':
		if r.file == nil {
			return
		}
		file := r.file
		r.file = nil
		if len(value) != 30 || !strings.HasPrefix(value, "Q1") {
			return
		}
		data, err := base64.StdEncoding.DecodeString(value[2:])
		if err != nil || len(data) != 20 {
			return
		}
		// The S package flag changes Q1 from SHA-1 to truncated SHA-256.
		prefix := "sha1:"
		if r.truncated {
			prefix = "sha256-160:"
		}
		file.digest = prefix + hex.EncodeToString(data)
	}
}

// Charge every decoded directory, file and array before allocation,
// including repeated references to the same ADB object.
type fileBudget struct {
	entries int
	words   int
}

func (r adbReader) fileArray(tag uint32, budget *fileBudget) ([]uint32, error) {
	if tag == 0 {
		return nil, nil
	}
	values, err := r.readObject(tag, adbTypeArray, budget)
	if err != nil {
		return nil, err
	}
	return values[1:], nil
}

// apk-tools ADB package.paths -> directory.files -> file.hashes.
// Skip link targets, whose digest describes a link, not regular file bytes.
func (r adbReader) fileOwners(tag uint32, p *installedPackage, owners common.FileOwners, budget *fileBudget) error {
	dirs, err := r.fileArray(tag, budget)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		dir, err := r.readObject(d, adbTypeObject, budget)
		if err != nil {
			return err
		}
		name, err := r.blobString(adbField(dir, 1))
		if err != nil {
			return err
		}
		files, err := r.fileArray(adbField(dir, 3), budget)
		if err != nil {
			return err
		}
		for _, v := range files {
			entry, err := r.readObject(v, adbTypeObject, budget)
			if err != nil {
				return err
			}
			if adbField(entry, 6) != 0 {
				continue
			}
			base, err := r.blobString(adbField(entry, 1))
			if err != nil {
				return err
			}
			file := p.selectFile(owners, name, base, 0)
			if file == nil {
				continue
			}
			hash, err := r.blob(adbField(entry, 5))
			if err != nil {
				return err
			}
			switch len(hash) {
			case 20:
				file.digest = "sha1:" + hex.EncodeToString(hash)
			case 32:
				file.digest = "sha256:" + hex.EncodeToString(hash)
			}
		}
	}
	return nil
}
