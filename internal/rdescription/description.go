// Package rdescription reads fields and source lines from R package DESCRIPTION files.
package rdescription

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

const MaxBytes = 1 << 20

type Field struct {
	Value    string
	Line     int
	Repeated bool
}

func Parse(data []byte) (map[string]Field, error) {
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("R DESCRIPTION exceeds size limit")
	}
	fields := map[string]Field{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), MaxBytes+1)
	line := 0
	previous := ""
	var text strings.Builder
	var field Field
	finish := func() {
		if previous != "" {
			field.Value = text.String()
			fields[previous] = field
			text.Reset()
			previous = ""
		}
	}
	for scanner.Scan() {
		line++
		value := strings.TrimSuffix(scanner.Text(), "\r")
		if value == "" {
			finish()
			continue
		}
		if value[0] == ' ' || value[0] == '\t' {
			if previous == "" {
				return nil, fmt.Errorf("R DESCRIPTION continuation without a field at line %d", line)
			}
			text.WriteByte(' ')
			text.WriteString(strings.TrimSpace(value))
			continue
		}
		key, content, ok := strings.Cut(value, ":")
		if !ok || key == "" || strings.TrimSpace(key) != key {
			return nil, fmt.Errorf("invalid R DESCRIPTION field at line %d", line)
		}
		finish()
		_, duplicate := fields[key]
		if duplicate && (key == "Package" || key == "Version" || key == "Built" || key == "Depends" || key == "Imports" || key == "LinkingTo") {
			return nil, fmt.Errorf("duplicate R DESCRIPTION %s field", key)
		}
		field = Field{Line: line, Repeated: duplicate}
		text.WriteString(strings.TrimSpace(content))
		previous = key
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	finish()
	return fields, nil
}
