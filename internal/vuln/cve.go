package vuln

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	_ "modernc.org/sqlite"
)

var cveID = regexp.MustCompile("^CVE-[0-9]{4}-[0-9]{4,}$")

type interval struct {
	Version string `json:"version"`
	Less    string `json:"lessThan,omitempty"`
	Through string `json:"lessThanOrEqual,omitempty"`
	Type    string `json:"versionType,omitempty"`
	Status  string `json:"status"`
	Changes []struct {
		At     string `json:"at"`
		Status string `json:"status"`
	} `json:"changes,omitempty"`
}
type cveProduct struct {
	Vendor     string            `json:"vendor,omitempty"`
	Product    string            `json:"product,omitempty"`
	PURL       string            `json:"packageURL,omitempty"`
	Collection string            `json:"collectionURL,omitempty"`
	Name       string            `json:"packageName,omitempty"`
	Default    string            `json:"defaultStatus,omitempty"`
	Versions   []interval        `json:"versions,omitempty"`
	Platforms  []string          `json:"platforms,omitempty"`
	Modules    []string          `json:"modules,omitempty"`
	Files      []string          `json:"programFiles,omitempty"`
	Routines   []json.RawMessage `json:"programRoutines,omitempty"`
}
type cveClaim struct {
	Published          string     `json:"published,omitempty"`
	RepositoryAdvisory string     `json:"repositoryAdvisory,omitempty"`
	ID                 string     `json:"id"`
	Provider           string     `json:"provider"`
	Digest             string     `json:"recordDigest"`
	Severity           string     `json:"severity,omitempty"`
	Updated            string     `json:"updated,omitempty"`
	Conditional        bool       `json:"conditional,omitempty"`
	Product            cveProduct `json:"affected"`
}
type cveContainer struct {
	Provider struct {
		ID string `json:"orgId"`
	} `json:"providerMetadata"`
	Affected   []cveProduct `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Applicability  []json.RawMessage            `json:"cpeApplicability"`
	Configurations []json.RawMessage            `json:"configurations"`
	Metrics        []map[string]json.RawMessage `json:"metrics"`
}

// This index namespace selects candidates by an upstream advisory URL. It is
// never a package ecosystem. The live advisory must also identify the package.
const advisoryIndex = "repository-advisory"

func (s cveContainer) advisoryReference(p cveProduct) string {
	if p.PURL != "" || p.Collection != "" || p.Vendor == "" || p.Product == "" {
		return ""
	}
	var found string
	for _, ref := range s.References {
		base, id, ok := strings.Cut(ref.URL, "/security/advisories/")
		if !ok || !strings.HasPrefix(base, "https://github.com/") || !ghsaID.MatchString(id) {
			continue
		}
		repo := repoName(base)
		owner, _, ok := strings.Cut(repo, "/")
		if !ok || !strings.EqualFold(owner, p.Vendor) || !strings.EqualFold(base, "https://github.com/"+repo) {
			continue
		}
		link := repositoryAdvisoryURL(repo, id)
		if found != "" && found != link {
			return "" // Several advisories could describe different products.
		}
		found = link
	}
	return found
}

type cveRecord struct {
	DataType string `json:"dataType"`
	Metadata struct {
		ID        string `json:"cveId"`
		State     string `json:"state"`
		Published string `json:"datePublished"`
		Updated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cveContainer   `json:"cna"`
		ADP []cveContainer `json:"adp"`
	} `json:"containers"`
}

func (p cveProduct) key() coordinate {
	if p.PURL != "" {
		return coordinateFromPURL(p.PURL)
	}
	switch strings.TrimRight(strings.ToLower(p.Collection), "/") {
	case "https://pypi.org", "https://pypi.org/project", "https://pypi.org/simple":
		return normalized("pypi", p.Name)
	case "https://rubygems.org", "https://rubygems.org/gems":
		return normalized("gem", p.Name)
	case "https://crates.io", "https://crates.io/crates":
		return normalized("cargo", p.Name)
	case "https://packagist.org", "https://packagist.org/packages":
		return normalized("composer", p.Name)
	case "https://pkg.go.dev", "https://proxy.golang.org":
		return normalized("golang", p.Name)
	case "https://www.nuget.org", "https://www.nuget.org/packages", "https://api.nuget.org/v3/index.json":
		return normalized("nuget", p.Name)
	case "https://repo.maven.apache.org/maven2", "https://repo1.maven.org/maven2":
		return normalized("maven", p.Name)
	case "https://hex.pm", "https://hex.pm/packages":
		return normalized("hex", p.Name)
	case "https://pub.dev", "https://pub.dev/packages":
		return normalized("pub", p.Name)
	case "https://hackage.haskell.org":
		return normalized("hackage", p.Name)
	case "https://www.npmjs.com", "https://www.npmjs.com/package", "https://registry.npmjs.org":
		return normalized("npm", p.Name)
	}
	return coordinate{}
}
func (c cveContainer) severity() string {
	for _, key := range []string{"cvssV4_0", "cvssV3_1", "cvssV3_0"} {
		for _, m := range c.Metrics {
			var v struct {
				Base string `json:"baseSeverity"`
			}
			if json.Unmarshal(m[key], &v) == nil && v.Base != "" {
				return strings.ToLower(v.Base)
			}
		}
	}
	return ""
}

type cveSource struct {
	Checked         string     `json:"checkedAt,omitempty"`
	RepositoryLinks bool       `json:"repositoryLinks,omitempty"`
	CachedOnly      bool       `json:"cachedOnly,omitempty"`
	Revision        string     `json:"revision,omitempty"`
	Records         int        `json:"records"`
	Indexed         int        `json:"indexedClaims"`
	Claims          []cveClaim `json:"claims,omitempty"`
	Issue           string     `json:"issue,omitempty"`
}
type recordReader func(func(string, io.Reader) error) error

func visitZip(z *zip.Reader, tempDir string, nested bool, visit func(string, io.Reader) error) error {
	for _, f := range z.File {
		name := path.Base(f.Name)
		if name == "cves.zip" && !nested {
			if f.UncompressedSize64 > 2<<30 {
				return errors.New("nested CVE archive exceeds limit")
			}
			err := func() error {
				r, e := f.Open()
				if e != nil {
					return e
				}
				defer r.Close()
				tmp, e := os.CreateTemp(tempDir, "cve-inner-*.zip")
				if e != nil {
					return e
				}
				defer os.Remove(tmp.Name())
				defer tmp.Close()
				n, e := io.Copy(tmp, io.LimitReader(r, int64(f.UncompressedSize64)+1))
				if e != nil {
					return e
				}
				inner, e := zip.NewReader(tmp, n)
				if e != nil {
					return e
				}
				return visitZip(inner, tempDir, true, visit)
			}()
			if err != nil {
				return err
			}
			continue
		}
		if !IsCVERecordFile(name) {
			continue
		}
		r, e := f.Open()
		if e != nil {
			return e
		}
		e = visit(name, r)
		r.Close()
		if e != nil {
			return e
		}
	}
	return nil
}

// IsCVERecordFile reports whether a basename is collected from a CVE List directory.
func IsCVERecordFile(name string) bool {
	return strings.HasSuffix(name, ".json") && cveID.MatchString(strings.TrimSuffix(name, ".json"))
}

func localRecords(source, tempDir string) recordReader {
	return func(visit func(string, io.Reader) error) error {
		if strings.HasSuffix(source, ".zip") {
			z, e := zip.OpenReader(source)
			if e != nil {
				return e
			}
			defer z.Close()
			return visitZip(&z.Reader, tempDir, false, visit)
		}
		return filepath.WalkDir(source, func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || !IsCVERecordFile(d.Name()) {
				return nil
			}
			f, e := os.Open(p)
			if e != nil {
				return e
			}
			defer f.Close()
			return visit(d.Name(), f)
		})
	}
}

// Index package coordinates and candidates with a publisher's advisory link.
// Preserve every ID in a delta:
// a rejection or corrected package name must supersede an older baseline row.
func buildIndex(ctx context.Context, dest string, read recordReader, allowEmpty bool) error {
	db, e := sql.Open("sqlite", dbURI(dest, "rwc"))
	if e != nil {
		return e
	}
	defer db.Close()
	_, e = db.ExecContext(ctx, "CREATE TABLE record(id TEXT PRIMARY KEY); CREATE TABLE claim(ecosystem TEXT,name TEXT,id TEXT,body BLOB);")
	if e != nil {
		return e
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	insert, e := tx.Prepare("INSERT INTO record VALUES(?)")
	if e != nil {
		return e
	}
	defer insert.Close()
	claim, e := tx.Prepare("INSERT INTO claim VALUES(?,?,?,?)")
	if e != nil {
		return e
	}
	defer claim.Close()
	n := 0
	e = read(func(name string, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, e := readBounded(r, 16<<20)
		if e != nil {
			return e
		}
		var rec cveRecord
		if e = json.Unmarshal(b, &rec); e != nil {
			return fmt.Errorf("%s: %w", name, e)
		}
		id := rec.Metadata.ID
		if id+".json" != name || rec.DataType != "CVE_RECORD" || (rec.Metadata.State != "PUBLISHED" && rec.Metadata.State != "REJECTED") {
			return fmt.Errorf("invalid CVE record %s", name)
		}
		n++
		if _, e = insert.Exec(id); e != nil {
			return e
		}
		if rec.Metadata.State == "REJECTED" {
			return nil
		}
		for _, s := range append([]cveContainer{rec.Containers.CNA}, rec.Containers.ADP...) {
			for _, p := range s.Affected {
				k := p.key()
				var link string
				if !supported(k) {
					link = s.advisoryReference(p)
					if link == "" {
						continue
					}
					k = coordinate{advisoryIndex, link}
				}
				c := cveClaim{RepositoryAdvisory: link, ID: id, Provider: s.Provider.ID, Digest: digest(b), Severity: s.severity(), Published: rec.Metadata.Published, Updated: rec.Metadata.Updated, Conditional: len(s.Applicability)+len(s.Configurations) > 0, Product: p}
				raw, e := json.Marshal(c)
				if e != nil {
					return e
				}
				if _, e = claim.Exec(k.Ecosystem, k.Name, id, raw); e != nil {
					return e
				}
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	if n == 0 && !allowEmpty {
		return errors.New("no CVE JSON records found")
	}
	if _, e = tx.Exec("CREATE INDEX package_claims ON claim(ecosystem,name)"); e != nil {
		return e
	}
	return tx.Commit()
}

func dbURI(p, mode string) string {
	name := filepath.ToSlash(p)
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	u := url.URL{Scheme: "file", Path: name, RawQuery: "mode=" + mode}
	return u.String()
}
func selectClaims(ctx context.Context, index, delta string, keys []coordinate) (cveSource, error) {
	result := cveSource{RepositoryLinks: true}
	db, e := sql.Open("sqlite", dbURI(index, "ro"))
	if e != nil {
		return result, e
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	query := "SELECT body FROM claim WHERE ecosystem=? AND name=?"
	counts := "SELECT (SELECT count(*) FROM record),(SELECT count(*) FROM claim)"
	if delta != "" {
		if _, e = db.ExecContext(ctx, "ATTACH DATABASE ? AS newer", dbURI(delta, "ro")); e != nil {
			return result, e
		}
		query += " AND id NOT IN (SELECT id FROM newer.record) UNION ALL SELECT body FROM newer.claim WHERE ecosystem=? AND name=?"
		counts = "SELECT (SELECT count(*) FROM record WHERE id NOT IN (SELECT id FROM newer.record))+(SELECT count(*) FROM newer.record),(SELECT count(*) FROM claim WHERE id NOT IN (SELECT id FROM newer.record))+(SELECT count(*) FROM newer.claim)"
	}
	if e = db.QueryRowContext(ctx, counts).Scan(&result.Records, &result.Indexed); e != nil {
		return result, e
	}
	for _, k := range keys {
		args := []any{k.Ecosystem, k.Name}
		if delta != "" {
			args = append(args, k.Ecosystem, k.Name)
		}
		rows, e := db.QueryContext(ctx, query+" ORDER BY body", args...)
		if e != nil {
			return result, e
		}
		for rows.Next() {
			var b []byte
			var c cveClaim
			if e = rows.Scan(&b); e == nil {
				e = json.Unmarshal(b, &c)
			}
			if e != nil {
				rows.Close()
				return result, e
			}
			result.Claims = append(result.Claims, c)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return result, e
		}
	}
	return result, nil
}
