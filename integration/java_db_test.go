package integration_test

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func javaIndexFixture(t *testing.T, jars ...[]byte) string {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "Java DB #1.sqlite")
	db, err := sql.Open("sqlite", filename)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE artifacts(id INTEGER PRIMARY KEY,group_id TEXT,artifact_id TEXT);
 CREATE TABLE indices(artifact_id INTEGER,version TEXT,sha1 BLOB,archive_type TEXT);
 CREATE INDEX indices_sha1_idx ON indices(sha1);
 INSERT INTO artifacts VALUES(1,'org.test','sample');`)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range jars {
		key := sha1.Sum(raw)
		if _, err = db.Exec("INSERT INTO indices VALUES (1,'1.2.3',?,'jar')", key[:]); err != nil {
			t.Fatal(err)
		}
	}
	return filename
}

func TestJavaDBCLI(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/MANIFEST.MF", []byte("Manifest-Version: 1.0\r\n\r\n")})
	db := javaIndexFixture(t, jar)
	file := filepath.Join(t.TempDir(), "unrelated-8.0.jar")
	if err := os.WriteFile(file, jar, 0600); err != nil {
		t.Fatal(err)
	}
	plain, _, code := ociTestScan(t, file)
	if code != 0 || len(plain.Components) != 1 || plain.Components[0].Version != "" {
		t.Fatal(plain)
	}
	got, output, code := ociTestScan(t, file, "--java-db", db)
	if code != 0 || len(got.Components) != 1 || hasArchiveIssue(got, "artifact_identity_unresolved") {
		t.Fatal(got, output)
	}
	c := got.Components[0]
	key := sha1.Sum(jar)
	sum := sha256.Sum256(jar)
	if c.ID != plain.Components[0].ID || c.Name != "org.test:sample" || c.Version != "1.2.3" || c.PURL != "pkg:maven/org.test/sample@1.2.3" || len(c.Hashes) != 2 || c.Hashes[0].Content != hex.EncodeToString(sum[:]) || c.Hashes[1].Content != hex.EncodeToString(key[:]) || len(c.Evidence) != 2 || c.Evidence[1].Method != "java-db-sha1" || len(got.Origins) != 0 {
		t.Fatalf("%+v", got)
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		raw, err := exec.Command(executable, "scan", file, "--java-db", db, "--format", format).Output()
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err = json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		validateMergedSBOMSchema(t, format, body)
		if !bytes.Contains(raw, []byte("java-db-sha1")) || !bytes.Contains(raw, []byte(hex.EncodeToString(sum[:]))) || !bytes.Contains(raw, []byte(hex.EncodeToString(key[:]))) {
			t.Fatal(string(raw))
		}
	}
	for _, tc := range []struct{ arg, issue string }{
		{javaIndexFixture(t), "artifact_identity_unresolved"},
		{javaIndexFixture(t, jar, jar), "java_db_ambiguous"},
	} {
		missed, _, code := ociTestScan(t, file, "--java-db", tc.arg)
		if code != 0 || !hasArchiveIssue(missed, tc.issue) || missed.Components[0].PURL != "" {
			t.Fatal(missed)
		}
	}
	for _, tc := range []struct {
		name     string
		conflict bool
	}{
		{"sample-1.2.4.jar", true},
		{"sample-1.2.3-classes.jar", false},
		{"sample.jar", false},
	} {
		copy := filepath.Join(t.TempDir(), tc.name)
		if err := os.WriteFile(copy, jar, 0600); err != nil {
			t.Fatal(err)
		}
		result, _, code := ociTestScan(t, copy, "--java-db", db)
		if code != 0 || hasArchiveIssue(result, "java_db_version_conflict") != tc.conflict || (result.Components[0].Version == "") != tc.conflict {
			t.Fatal(tc, result)
		}
	}
	other := filepath.Join(t.TempDir(), "sample.war")
	if err := os.WriteFile(other, jar, 0600); err != nil {
		t.Fatal(err)
	}
	if missed, _, code := ociTestScan(t, other, "--java-db", db); code != 0 || missed.Components[0].Version != "" {
		t.Fatal("used a JAR row for a WAR", missed)
	}
	for _, invalid := range []string{file, filepath.Join(t.TempDir(), "missing.db")} {
		if _, output, code := ociTestScan(t, file, "--java-db", invalid); code == 0 || !strings.Contains(output, "--java-db") {
			t.Fatal(output)
		}
	}
	for _, flag := range []string{"--output", "--report"} {
		if err := exec.Command(executable, "scan", file, "--java-db", db, flag, db).Run(); err == nil {
			t.Fatal("allowed output over index")
		}
	}
}

func TestJavaDBArchiveBoundaries(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/MANIFEST.MF", []byte("Manifest-Version: 1.0\r\n\r\n")})
	identified := javaFixtureArchive(t, "java-jar-basic", "sample.jar")
	db := javaIndexFixture(t, jar, identified)
	root := t.TempDir()
	write := func(name string, data []byte) string {
		file := filepath.Join(root, name)
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	direct := write("identified.jar", identified)
	if doc, _, code := ociTestScan(t, direct, "--java-db", db); code != 0 || doc.Components[0].Name == "org.test:sample" || doc.Components[0].Version == "" {
		t.Fatal(doc)
	}
	write("bundle.war", embeddedZIP(t, gemTestEntry{"WEB-INF/lib/unknown.jar", jar}))
	write("host.nupkg", embeddedZIP(t, gemTestEntry{"host.nuspec", []byte("<package><metadata><id>host</id><version>1.0</version></metadata></package>")}, gemTestEntry{"jar/unknown.jar", jar}))
	gem := writeGemTestArchive(t, []gemTestEntry{{"metadata", []byte("--- !ruby/object:Gem::Specification\nname: sample\nversion: 1.0.0\n")}, {"data.tar.gz", gemTestPayload(t, "lib/other.jar", jar)}})
	if doc, _, code := ociTestScan(t, gem, "--java-db", db); code != 0 || len(doc.Components) != 2 || hasArchiveIssue(doc, "artifact_identity_unresolved") {
		t.Fatal(doc)
	}
	doc, output, code := ociTestScan(t, root, "--all", "--recursive", "--include-archives", "--java-db", db)
	if code != 0 {
		t.Fatal(output)
	}
	ids := map[string]bool{}
	for _, c := range doc.Components {
		if c.Name == "org.test:sample" && c.Kind == "package" {
			ids[c.ID] = true
		}
	}
	if len(ids) != 2 {
		t.Fatalf("missing distinct embedded identities: %+v", doc)
	}
}

func TestJavaDBImageCacheIsolation(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/MANIFEST.MF", []byte("Manifest-Version: 1.0\r\n\r\n")})
	db := javaIndexFixture(t, jar)
	layout := ociTestLayout(t)
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: []ociTestEntry{{name: "opt/app/renamed.jar", data: jar}}}}))
	for _, src := range []string{layout, ociTestArchive(t, layout, "image.oci.tar")} {
		cache := t.TempDir()
		for _, indexed := range []bool{false, true, false} {
			args := []string{"--cache-dir", cache}
			if indexed {
				args = append(args, "--java-db", db)
			}
			doc, out, code := ociTestScan(t, src, args...)
			if code != 0 || len(doc.Components) != 1 || (doc.Components[0].Name == "org.test:sample") != indexed {
				t.Fatalf("%s %v %v %+v", src, indexed, out, doc)
			}
		}
	}
}

func TestJavaDBForeignDescriptor(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/maven/foreign/other/pom.properties", []byte("groupId=foreign\nartifactId=other\nversion=2.0\n")})
	db := javaIndexFixture(t, jar)
	for _, tc := range []struct {
		file, want string
		conflict   bool
	}{
		{"unknown.jar", "foreign:other", false},
		{"sample-1.2.3.jar", "org.test:sample", true},
	} {
		file := filepath.Join(t.TempDir(), tc.file)
		if err := os.WriteFile(file, jar, 0600); err != nil {
			t.Fatal(err)
		}
		doc, _, code := ociTestScan(t, file, "--java-db", db)
		if code != 0 || len(doc.Components) != 1 || doc.Components[0].Name != tc.want || hasArchiveIssue(doc, "archive_coordinate_conflict") != tc.conflict {
			t.Fatal(tc, doc)
		}
	}
}

func TestJavaDBManifestExclusion(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, "index.json")
	qualityWrite(t, index, qualityRead(t, javaIndexFixture(t)))
	qualityWrite(t, filepath.Join(dir, "config.yaml"), qualityRead(t, filepath.Join("..", "testdata", "kubernetes", "config-only.yaml")))
	qualityCLI(t, 0, "scan", dir, "--manager", "kubernetes", "--network", "allow", "--platform", "linux/amd64", "--java-db", index)
}

func TestJavaDBConflictPreservesDescriptor(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/maven/org.test/sample/pom.properties", []byte("groupId=org.test\nartifactId=sample\nversion=1.2.3\n")})
	file := filepath.Join(t.TempDir(), "sample-1.2.4.jar")
	qualityWrite(t, file, jar)
	doc, _, code := ociTestScan(t, file, "--java-db", javaIndexFixture(t, jar))
	if code != 0 || len(doc.Components) != 1 || doc.Components[0].Version != "1.2.3" || !hasArchiveIssue(doc, "java_db_version_conflict") {
		t.Fatal(doc)
	}
}
