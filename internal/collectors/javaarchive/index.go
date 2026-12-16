package javaarchive

import (
	"crypto/sha1" // Java DB v1 uses SHA-1 as its lookup key.
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	_ "modernc.org/sqlite"

	"github.com/Pirikara/Ravel/internal/model"
)

// Index is a read-only Trivy Java DB v1 snapshot. A nil index keeps archive
// collection independent of external data, including any user caches.
type Index struct {
	db     *sql.DB
	lookup *sql.Stmt
}

func OpenIndex(filename string) (*Index, error) {
	name, err := filepath.Abs(filename)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("Java DB must be a regular file")
	}
	path := filepath.ToSlash(name)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	// Use the digest index even on an empty snapshot. A schema without the
	// index would otherwise cause a full database scan for every member.
	stmt, err := db.Prepare(`SELECT a.group_id, a.artifact_id, i.version
 FROM indices AS i INDEXED BY indices_sha1_idx JOIN artifacts AS a ON a.id=i.artifact_id
 WHERE i.sha1=? AND i.archive_type=? LIMIT 2`)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("invalid Java DB: %w", err)
	}
	// database/sql drivers may defer compilation until the first query.
	idx := &Index{db: db, lookup: stmt}
	if _, _, err := idx.find(make([]byte, sha1.Size), "jar"); err != nil {
		idx.Close()
		return nil, fmt.Errorf("invalid Java DB: %w", err)
	}
	return idx, nil
}

func (idx *Index) Close() error {
	_ = idx.lookup.Close()
	return idx.db.Close()
}

func (idx *Index) find(key []byte, kind string) (*coordinate, bool, error) {
	rows, err := idx.lookup.Query(key, kind)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var match *coordinate
	for rows.Next() {
		if match != nil {
			return nil, true, nil
		}
		var c coordinate
		if err := rows.Scan(&c.group, &c.artifact, &c.version); err != nil {
			return nil, false, err
		}
		for _, value := range []string{c.group, c.artifact, c.version} {
			if value == "" || value == "." || value == ".." || len(value) > 256 || strings.ContainsAny(value, "/:\\?#@") || strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
				return nil, false, errors.New("invalid Java DB coordinate")
			}
		}
		match = &c
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return match, false, nil
}

// Only use a filename to flag a disagreement for the same artifact.
// Renamed files and classifier suffixes cannot supply a version.
var releaseName = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+([.-][[:alnum:]_.+-]+)?$`)

func contradictsVersion(name string, c coordinate) bool {
	base := filepath.Base(name)
	version, ok := strings.CutPrefix(strings.TrimSuffix(base, filepath.Ext(base)), c.artifact+"-")
	return ok && version != c.version && !strings.HasPrefix(version, c.version+"-") && releaseName.MatchString(version)
}

type indexDecision uint8

const (
	indexUnused indexDecision = iota
	indexMatched
	indexConflict
)

// Only displace a foreign descriptor if the digest and exact release
// filename agree on another artifact. A digest alone cannot distinguish
// identical bytes published under multiple coordinates.
func (idx *Index) resolve(doc *model.Document, key []byte, name string, descriptor *coordinate) (*coordinate, indexDecision) {
	if idx == nil {
		return descriptor, indexUnused
	}
	kind := "jar"
	if strings.EqualFold(filepath.Ext(name), ".war") {
		kind = "war"
	}
	c, ambiguous, err := idx.find(key, kind)
	if err != nil {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "java_db_lookup_failed", Name: name})
	} else if ambiguous {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "java_db_ambiguous", Name: name})
	} else if c != nil && contradictsVersion(name, *c) {
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "java_db_version_conflict", Name: name, Scope: c.group + ":" + c.artifact + "@" + c.version})
		return descriptor, indexConflict
	}
	if c == nil {
		return descriptor, indexUnused
	}
	if descriptor != nil {
		if c.artifact == descriptor.artifact || filepath.Base(name) != c.artifact+"-"+c.version+"."+kind {
			return descriptor, indexUnused
		}
		doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "archive_coordinate_conflict", Name: name, Scope: descriptor.group + ":" + descriptor.artifact + "@" + descriptor.version})
	}
	return c, indexMatched
}

func matchEvidence(c *model.Component, key []byte) {
	proof := c.Evidence[0]
	proof.Method = model.JavaDBMatch
	c.Evidence = append(c.Evidence, proof)
	c.Hashes = append(c.Hashes, model.Hash{Alg: "SHA-1", Content: hex.EncodeToString(key)})
}
