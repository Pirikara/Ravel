package common

import (
	"fmt"
	"io"
	"os"
)

// ReadLocalInput reads a bounded regular file under an already opened root.
func ReadLocalInput(root *os.Root, path string, maxBytes int64) ([]byte, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("input %s is not a regular file or exceeds %d bytes", path, maxBytes)
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("input %s exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}
