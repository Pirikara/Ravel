package graphmodel

import (
	"embed"
	"fmt"
	"strings"
	"testing"
)

// The header gives the endpoints for each bit of the input mask. The
// hex digit at offset mask is the result computed by Oracle.lean.
//
//go:embed testdata/*.hex
var tables embed.FS

type arc struct{ from, to int }
type oracleTable struct {
	layout []arc
	values []byte
}

func readTable(t *testing.T, file string, n, inputBits, outputBits int) oracleTable {
	t.Helper()
	data, err := tables.ReadFile("testdata/" + file + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	header, body, ok := strings.Cut(string(data), "\n")
	if !ok {
		t.Fatalf("%s: missing layout", file)
	}
	var table oracleTable
	seen := map[arc]bool{}
	for _, field := range strings.Fields(header) {
		if len(field) != 2 {
			t.Fatalf("%s: invalid arc %q", file, field)
		}
		e := arc{int(field[0]) - '0', int(field[1]) - '0'}
		if e.from < 0 || e.from > n || e.to <= 0 || e.to > n || e.from == e.to || seen[e] {
			t.Fatalf("%s: invalid or duplicate arc %q", file, field)
		}
		seen[e] = true
		table.layout = append(table.layout, e)
	}
	if len(table.layout) != n*n {
		t.Fatalf("%s: incomplete layout", file)
	}
	for _, digit := range body {
		if digit == '\n' {
			continue
		}
		value := strings.IndexRune("0123456789abcdef", digit)
		if value < 0 || value >= 1<<outputBits {
			t.Fatalf("%s: invalid digit %q at mask %#x", file, digit, len(table.values))
		}
		table.values = append(table.values, byte(value))
	}
	if len(table.values) != 1<<inputBits {
		t.Fatalf("%s: got %d results, want %d", file, len(table.values), 1<<inputBits)
	}
	return table
}

func reachability(t *testing.T, n int) oracleTable {
	t.Helper()
	return readTable(t, fmt.Sprintf("reach%d", n), n, n*n, n)
}

func (table oracleTable) topology(n, mask int) (Graph, int) {
	g := make(Graph, n+1)
	for i, e := range table.layout {
		if mask&(1<<i) != 0 {
			g[e.from] |= 1 << e.to
		}
	}
	// The Go inventory reserves bit 0 for the implicit root.
	return g, int(table.values[mask]) << 1
}
