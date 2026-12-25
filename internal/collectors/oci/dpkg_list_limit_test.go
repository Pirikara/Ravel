package oci

import (
	"bytes"
	"errors"
	"testing"
)

func TestDPKGRecordLimit(t *testing.T) {
	for _, checksums := range []bool{false, true} {
		row := bytes.Repeat([]byte{'x'}, maxDPKGInfoLineBytes-1)
		row = append(row, '\n')
		data := bytes.Repeat(row, 2)
		if _, err := readDPKGFileList(bytes.NewReader(data), int64(len(data)), checksums); err != nil {
			t.Fatalf("multiple bounded records: %v", err)
		}
		data[len(row)-1] = 'x'
		if _, err := readDPKGFileList(bytes.NewReader(data), int64(len(data)), checksums); !errors.Is(err, errDPKGInfoLineLimit) {
			t.Fatalf("expected a record limit error, got %v", err)
		}
	}
}
