// Command reference compares a candidate to a prevalidated experiment input.
// It is an independent, unproved control. It does not validate dpkg grammar.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

type record struct{ name, version, arch string }

func inventory(raw []byte) (map[int]record, error) {
	rows := map[int]record{}
	fields := map[string]string{}
	start := 0
	for i, text := range strings.Split(string(raw)+"\n", "\n") {
		if strings.TrimSpace(text) == "" {
			if start != 0 {
				words := strings.Fields(fields["status"])
				if len(words) != 3 {
					return nil, fmt.Errorf("unlabelled status at %d", start)
				}
				if words[2] == "installed" {
					rows[start] = record{fields["package"], fields["version"], fields["architecture"]}
				}
				start = 0
				clear(fields)
			}
			continue
		}
		if text[0] == ' ' || text[0] == '\t' {
			continue
		}
		if start == 0 {
			start = i + 1
		}
		k, v, ok := strings.Cut(text, ":")
		if !ok {
			return nil, fmt.Errorf("bad field at %d", i+1)
		}
		fields[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	return rows, nil
}

type object = map[string]any

// Decode using tokens so a repeated field cannot overwrite an earlier one.
func read(d *json.Decoder) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		obj := object{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("expected object key")
			}
			if _, exists := obj[key]; exists {
				return nil, fmt.Errorf("repeated key")
			}
			obj[key], err = read(d)
			if err != nil {
				return nil, err
			}
		}
		_, err = d.Token()
		return obj, err
	case json.Delim('['):
		var a []any
		for d.More() {
			v, err := read(d)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err = d.Token()
		return a, err
	default:
		return token, nil
	}
}

func matches(data []byte, source, digest string, rows map[int]record) bool {
	if !utf8.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := read(d)
	if err != nil {
		return false
	}
	if _, err = d.Token(); err != io.EOF {
		return false
	}
	doc, _ := v.(object)
	coverage, _ := doc["coverage"].(object)
	cs, ok := doc["components"].([]any)
	edges, hasEdges := doc["edges"].([]any)
	if !ok || !hasEdges || len(cs) != len(rows) || doc["schemaVersion"] != "0.1" || doc["source"] != source || coverage["manager"] != "dpkg" {
		return false
	}
	if snapshots, present := doc["inputSnapshots"]; present || len(cs) == 0 {
		want := []any{object{"kind": "dpkg-status-file", "path": source, "digest": digest}}
		if !reflect.DeepEqual(snapshots, want) {
			return false
		}
	}
	ids := map[string]object{}
	for _, value := range cs {
		c, _ := value.(object)
		id, _ := c["id"].(string)
		ev, _ := c["evidence"].([]any)
		if id == "" || id == "root" || ids[id] != nil || len(ev) != 1 || c["kind"] != "package" || c["context"] != "status=installed" {
			return false
		}
		proof, _ := ev[0].(object)
		n, _ := proof["line"].(json.Number)
		line, err := strconv.Atoi(n.String())
		expected, ok := rows[line]
		if err != nil || !ok || len(proof) != 5 || proof["collector"] != "dpkg-status" || proof["method"] != "installed-database" || proof["inputPath"] != source || proof["inputDigest"] != digest {
			return false
		}
		if c["name"] != expected.name || c["version"] != expected.version || c["platform"] != expected.arch {
			return false
		}
		delete(rows, line)
		ids[id] = proof
	}
	members := map[string]bool{}
	for _, value := range edges {
		e, _ := value.(object)
		to, _ := e["to"].(string)
		from, _ := e["from"].(string)
		kind, _ := e["kind"].(string)
		if kind == "" || ids[to] == nil {
			return false
		}
		if kind != "installed" {
			if ids[from] == nil {
				return false
			}
			continue
		}
		if condition, present := e["condition"]; present && condition != "" {
			return false
		}
		if from != "root" || members[to] || !reflect.DeepEqual(ids[to], e["evidence"]) {
			return false
		}
		members[to] = true
	}
	return len(rows) == 0 && len(members) == len(ids)
}

func run(path, candidate string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(candidate)
	if err != nil {
		return false, err
	}
	rows, err := inventory(raw)
	if err != nil {
		return false, err
	}
	return matches(data, path, fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), rows), nil
}

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	ok, err := run(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(3)
	}
}
