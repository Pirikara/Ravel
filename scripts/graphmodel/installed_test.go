package graphmodel

import (
	"database/sql"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/collectors/apk"
	"github.com/Pirikara/Ravel/internal/collectors/dpkg"
	"github.com/Pirikara/Ravel/internal/collectors/rpm"
	"github.com/Pirikara/Ravel/internal/model"
)

func TestInstalledGraphs(t *testing.T) {
	t.Run("dpkg", func(t *testing.T) {
		Run(t, installed, Contract{rootKind: "installed", Version: "1.0.0-1"}, func(g Graph) (model.Document, error) {
			var b strings.Builder
			for v := 1; v < len(g); v++ {
				fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0.0-1\n", Name(v))
				if g[v] != 0 {
					fmt.Fprintf(&b, "Depends: %s\n", strings.Join(g.Targets(v), ", "))
				}
				b.WriteString("\n")
			}
			return dpkg.CollectBytes([]byte(b.String()), "var/lib/dpkg/status", "root")
		})
	})
	t.Run("apk", func(t *testing.T) {
		Run(t, installed, Contract{rootKind: "installed", Version: "1.0.0-r0"}, func(g Graph) (model.Document, error) {
			var b strings.Builder
			for v := 1; v < len(g); v++ {
				fmt.Fprintf(&b, "P:%s\nV:1.0.0-r0\nA:x86_64\n", Name(v))
				if g[v] != 0 {
					fmt.Fprintf(&b, "D:%s\n", strings.Join(g.Targets(v), " "))
				}
				b.WriteString("\n")
			}
			return apk.CollectBytes([]byte(b.String()), "lib/apk/db/installed", "root")
		})
	})
	t.Run("rpm", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err = db.Exec("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)"); err != nil {
			t.Fatal(err)
		}
		Run(t, installed, Contract{rootKind: "installed", Version: "1.0.0-1"}, func(g Graph) (model.Document, error) {
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			for v := 1; v < len(g); v++ {
				if _, err := tx.Exec("INSERT OR REPLACE INTO Packages VALUES (?, ?)", v, rpmHeader(Name(v), g.Targets(v))); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			return rpm.Collect(path, "root")
		})
	})
}

// A minimal installed RPM header. Each index entry contains a tag, type,
// byte offset and element count. The three Requires arrays are parallel.
func rpmHeader(name string, deps []string) []byte {
	var index, values []byte
	field := func(tag, kind, count int, value string) {
		for _, n := range []int{tag, kind, len(values), count} {
			index = binary.BigEndian.AppendUint32(index, uint32(n))
		}
		values = append(values, value...)
	}
	field(1000, 6, 1, name+"\x00")
	field(1001, 6, 1, "1.0.0\x00")
	field(1002, 6, 1, "1\x00")
	field(1022, 6, 1, "x86_64\x00")
	if n := len(deps); n > 0 {
		for len(values)%4 != 0 {
			values = append(values, 0)
		}
		field(1048, 4, n, strings.Repeat("\x00", 4*n))
		field(1049, 8, n, strings.Join(deps, "\x00")+"\x00")
		field(1050, 8, n, strings.Repeat("\x00", n))
	}
	header := binary.BigEndian.AppendUint32(nil, uint32(len(index)/16))
	header = binary.BigEndian.AppendUint32(header, uint32(len(values)))
	return append(append(header, index...), values...)
}
