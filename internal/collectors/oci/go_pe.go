package oci

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

func isPEMagic(prefix []byte) bool { return bytes.HasPrefix(prefix, []byte("MZ")) }

// Bound the PE tables used by debug/buildinfo before parsing them. No Windows
// executable is run, and ordinary non-Go PE files remain unrecognized.
func guardPEMetadata(reader io.ReaderAt, size int64) error {
	invalid := errors.New("invalid or oversized PE metadata")
	if size < 96 {
		return invalid
	}
	dos := make([]byte, 64)
	if _, err := reader.ReadAt(dos, 0); err != nil || !isPEMagic(dos) {
		return invalid
	}
	offset := int64(binary.LittleEndian.Uint32(dos[60:64]))
	if offset < 64 || offset > size-24 {
		return invalid
	}
	header := make([]byte, 24)
	if _, err := reader.ReadAt(header, offset); err != nil || !bytes.Equal(header[:4], []byte{'P', 'E', 0, 0}) {
		return invalid
	}
	sections := int64(binary.LittleEndian.Uint16(header[6:8]))
	optional := int64(binary.LittleEndian.Uint16(header[20:22]))
	if sections == 0 || sections > 1024 || optional < 96 || optional > 4096 || offset+24+optional+sections*40 > size {
		return invalid
	}
	opt := make([]byte, optional)
	if _, err := reader.ReadAt(opt, offset+24); err != nil {
		return invalid
	}
	var directories int
	switch binary.LittleEndian.Uint16(opt[:2]) {
	case 0x10b:
		directories = 92
	case 0x20b:
		directories = 108
	default:
		return invalid
	}
	if len(opt) < directories+4 {
		return invalid
	}
	n := int64(binary.LittleEndian.Uint32(opt[directories : directories+4]))
	if n > 16 || int64(directories+4)+n*8 > optional {
		return invalid
	}
	symbols := int64(binary.LittleEndian.Uint32(header[16:20]))
	symbolOffset := int64(binary.LittleEndian.Uint32(header[12:16]))
	if symbols*18 > 16<<20 || symbols > 0 && symbolOffset == 0 {
		return invalid
	}
	if symbolOffset > 0 {
		end := symbolOffset + symbols*18
		if end > size-4 {
			return invalid
		}
		length := make([]byte, 4)
		if _, err := reader.ReadAt(length, end); err != nil {
			return invalid
		}
		strings := int64(binary.LittleEndian.Uint32(length))
		if strings > 4<<20 || end+strings > size {
			return invalid
		}
	}
	relocations := int64(0)
	for i := int64(0); i < sections; i++ {
		s := make([]byte, 40)
		if _, err := reader.ReadAt(s, offset+24+optional+i*40); err != nil {
			return invalid
		}
		dataOffset, dataSize := int64(binary.LittleEndian.Uint32(s[20:24])), int64(binary.LittleEndian.Uint32(s[16:20]))
		if dataOffset != 0 && dataOffset+dataSize > size {
			return invalid
		}
		rn, rp := int64(binary.LittleEndian.Uint16(s[32:34])), int64(binary.LittleEndian.Uint32(s[24:28]))
		relocations += rn
		if relocations > 100_000 || rn > 0 && (rp == 0 || rp+rn*10 > size) {
			return invalid
		}
	}
	return nil
}
