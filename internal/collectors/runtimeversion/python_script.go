package runtimeversion

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Discover PEP 723 metadata without allocating a copy of every Python source
// file or treating every Python directory as a package-manager project.
func hasScriptBlock(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSourceBytes {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	r := bufio.NewReader(io.LimitReader(file, maxSourceBytes))
	var continuation bool
	for {
		line, err := r.ReadSlice('\n')
		if !continuation && bytes.Equal(bytes.TrimRight(line, "\r\n"), []byte("# /// script")) {
			return true
		}
		continuation = errors.Is(err, bufio.ErrBufferFull)
		if err != nil && !continuation {
			return false
		}
	}
}

func parseScriptBlock(data []byte, add addRuntime) error {
	inside, found := false, false
	var block strings.Builder
	var requirement, pointer string
	var start int
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case !inside && line == "# /// script":
			inside = true
			start = i + 1
			block.Reset()
		case inside && line == "# ///":
			if found {
				return errors.New("duplicate script metadata")
			}
			var meta struct {
				RequiresPython string `toml:"requires-python"`
			}
			if err := toml.Unmarshal([]byte(block.String()), &meta); err != nil {
				return err
			}
			found, inside, requirement = true, false, meta.RequiresPython
			pointer = fmt.Sprintf("line:%d", start)
		case inside && (line == "#" || strings.HasPrefix(line, "# ")):
			block.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "#"), " "))
			block.WriteByte('\n')
		default:
			inside = false
		}
	}
	if found {
		return add.literal("python", requirement, "compatibility", pointer, "script")
	}
	return nil
}
