package rpm

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"time"
)

// SelectDatabase keeps the only candidate left after excluding verified
// empty SQLite stores. A single database still follows the normal parser.
// Never choose between competing stores by size, path preference or mtime.
func SelectDatabase(paths []string, empty func(string) bool) (string, bool) {
	if len(paths) == 1 {
		return paths[0], true
	}
	var selected string
	for _, name := range paths {
		if filepath.Base(name) == "rpmdb.sqlite" && empty(name) {
			continue
		}
		if selected != "" {
			return "", false
		}
		selected = name
	}
	return selected, selected != ""
}

// EmptySQLiteFile applies the same WAL and size checks as Collect.
func EmptySQLiteFile(file string) bool {
	data, err := readDatabase(file)
	return err == nil && EmptySQLite(data)
}

// EmptySQLite requires a readable Packages table without a single row.
// Count database rows, including keys and records omitted by the collector.
func EmptySQLite(data []byte) bool {
	if len(data) > MaxDatabaseBytes || !bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
		return false
	}
	file, err := os.CreateTemp("", "ravel-rpm-check-*.sqlite")
	if err != nil {
		return false
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		return false
	}
	db, err := sql.Open("sqlite", file.Name()+"?mode=ro&immutable=1")
	if err != nil {
		return false
	}
	defer db.Close()
	// Only an ordinary, stored table can establish that no rows exist.
	// A view or virtual table could compute its contents on demand.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	const schema = `SELECT rootpage FROM main.sqlite_schema
		WHERE type = 'table' AND name = 'Packages' COLLATE NOCASE AND rootpage > 0`
	var root int
	if err := db.QueryRowContext(ctx, schema).Scan(&root); err != nil {
		return false
	}
	var n, size int
	err = db.QueryRowContext(ctx, "SELECT hnum, length(blob) FROM main.Packages LIMIT 1").Scan(&n, &size)
	return err == sql.ErrNoRows
}
